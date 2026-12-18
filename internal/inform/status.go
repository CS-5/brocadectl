package inform

import "time"

// Status is what the web UI shows about the inform reporter.
type Status struct {
	Enabled      bool
	URL          string
	MAC          string
	Model        string
	Adopted      bool
	CfgVersion   string
	Interval     time.Duration
	LastInform   time.Time
	LastResponse string // _type of the last reply, e.g. noop or setparam
	LastError    string
	Informs      uint64
}
