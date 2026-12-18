package inform

import "time"

// Phase classifies the inform reporter's current operational lifecycle state.
type Phase string

const (
	PhaseDisabled Phase = "disabled" // inform reporting is not enabled
	PhaseWaiting  Phase = "waiting"  // waiting for the first SNMP snapshot or usable chassis MAC
	PhasePending  Phase = "pending"  // sending informs; awaiting adoption click in UniFi Network
	PhaseAdopted  Phase = "adopted"  // adopted by the controller and heartbeating cleanly
	PhaseError    Phase = "error"    // most recent inform attempt failed
)

// Label returns a concise human-readable description of the phase.
func (p Phase) Label() string {
	switch p {
	case PhaseDisabled:
		return "Disabled"
	case PhaseWaiting:
		return "Waiting for switch"
	case PhasePending:
		return "Pending adoption"
	case PhaseAdopted:
		return "Adopted"
	case PhaseError:
		return "Error"
	default:
		return string(p)
	}
}

// Status is what the web UI shows about the inform reporter.
type Status struct {
	Enabled      bool
	Phase        Phase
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

// EffectivePhase returns Phase when explicitly set, or derives it from the status fields
// for backwards compatibility with callers constructing Status literals directly.
func (s Status) EffectivePhase() Phase {
	if s.Phase != "" {
		return s.Phase
	}
	switch {
	case !s.Enabled:
		return PhaseDisabled
	case s.LastError != "":
		return PhaseError
	case s.Adopted:
		return PhaseAdopted
	case s.Informs > 0:
		return PhasePending
	default:
		return PhaseWaiting
	}
}
