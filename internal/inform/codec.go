// Package inform reports the switch to a UniFi Network controller as an adopted UniFi switch,
// speaking the device-side "inform" protocol.
package inform

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/golang/snappy"
)

// DefaultKey is md5("ubnt"), the key a factory-default device uses until the controller issues an authkey.
const DefaultKey = "ba86f2bbe107c7c57eb5f2690775c712"

const (
	flagEncrypted = 0x01
	flagZlib      = 0x02
	flagSnappy    = 0x04
	flagGCM       = 0x08

	// maxDecoded bounds a decompressed payload so a small packet cannot expand without limit.
	maxDecoded = 8 << 20

	headerLen = 40
	magic     = "TNBU"
)

// Encode builds an inform packet: a 40-byte header followed by the zlib-compressed,
// AES-128 encrypted JSON payload. In GCM mode the whole header is the AAD, and the
// 16-byte IV is used as the nonce (UniFi uses a non-standard nonce size).
func Encode(mac string, key string, payload any, gcm bool) ([]byte, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return nil, fmt.Errorf("bad mac %q", mac)
	}
	k, err := parseKey(key)
	if err != nil {
		return nil, err
	}
	js, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	if _, err := zw.Write(js); err != nil {
		return nil, fmt.Errorf("zlib write: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zlib close: %w", err)
	}
	body := zb.Bytes()

	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	flags := uint16(flagEncrypted | flagZlib)
	var plen int
	if gcm {
		flags |= flagGCM
		plen = len(body) + 16
	} else {
		plen = len(body) + 16 - len(body)%16
	}
	hdr := header(hw, flags, iv, plen)
	if gcm {
		aead, err := cipher.NewGCMWithNonceSize(block, 16)
		if err != nil {
			return nil, err
		}
		return aead.Seal(hdr, iv, body, hdr), nil
	}
	pad := 16 - len(body)%16
	padded := append(append([]byte{}, body...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	return append(hdr, ct...), nil
}

func header(mac net.HardwareAddr, flags uint16, iv []byte, plen int) []byte {
	h := make([]byte, 0, headerLen)
	h = append(h, magic...)
	h = binary.BigEndian.AppendUint32(h, 0)
	h = append(h, mac...)
	h = binary.BigEndian.AppendUint16(h, flags)
	h = append(h, iv...)
	h = binary.BigEndian.AppendUint32(h, 1)
	h = binary.BigEndian.AppendUint32(h, uint32(plen))
	return h
}

// Decode parses and decrypts an inform packet into a JSON object.
func Decode(data []byte, key string) (map[string]any, error) {
	if len(data) < headerLen || string(data[:4]) != magic {
		return nil, errors.New("not an inform packet")
	}
	flags := binary.BigEndian.Uint16(data[14:16])
	iv := data[16:32]
	plen := int(binary.BigEndian.Uint32(data[36:40]))
	if headerLen+plen > len(data) {
		return nil, fmt.Errorf("truncated packet: header says %d bytes, have %d", plen, len(data)-headerLen)
	}
	body := data[headerLen : headerLen+plen]
	if flags&flagEncrypted != 0 {
		k, err := parseKey(key)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		if flags&flagGCM != 0 {
			aead, err := cipher.NewGCMWithNonceSize(block, 16)
			if err != nil {
				return nil, err
			}
			if body, err = aead.Open(nil, iv, body, data[:headerLen]); err != nil {
				return nil, fmt.Errorf("gcm: %w", err)
			}
		} else {
			if len(body) == 0 || len(body)%16 != 0 {
				return nil, errors.New("cbc payload not block aligned")
			}
			pt := make([]byte, len(body))
			cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, body)
			pad := int(pt[len(pt)-1])
			if pad == 0 || pad > 16 || pad > len(pt) {
				return nil, errors.New("cbc: bad padding (wrong key?)")
			}
			body = pt[:len(pt)-pad]
		}
	}
	switch {
	case flags&flagSnappy != 0:
		n, err := snappy.DecodedLen(body)
		if err != nil {
			return nil, fmt.Errorf("snappy: %w", err)
		}
		if n > maxDecoded {
			return nil, fmt.Errorf("snappy: payload decodes to %d bytes, over the %d byte limit", n, maxDecoded)
		}
		if body, err = snappy.Decode(nil, body); err != nil {
			return nil, fmt.Errorf("snappy: %w", err)
		}
	case flags&flagZlib != 0:
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("zlib: %w", err)
		}
		if body, err = io.ReadAll(io.LimitReader(zr, maxDecoded+1)); err != nil {
			return nil, fmt.Errorf("zlib: %w", err)
		}
		if len(body) > maxDecoded {
			return nil, fmt.Errorf("zlib: payload exceeds the %d byte limit", maxDecoded)
		}
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("json: %w", err)
	}
	return out, nil
}

func parseKey(key string) ([]byte, error) {
	k, err := hex.DecodeString(key)
	if err != nil || len(k) != 16 {
		return nil, errors.New("authkey must be 32 hex characters")
	}
	return k, nil
}
