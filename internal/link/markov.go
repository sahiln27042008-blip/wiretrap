package link

import "github.com/sahiln27042008-blip/wiretrap/internal/prng"

// Profile models physical link characteristics (Fiber, Wireless, Multi-Path)
// using a 2-state Gilbert-Elliott Markov chain (GOOD <-> BAD) for realistic burst loss/jitter.
type Profile struct {
	Name        string  `json:"name"`
	BaseDelayMs int     `json:"baseDelayMs"`
	JitterMs    int     `json:"jitterMs"`
	PGoodToBad  float64 `json:"pGoodToBad"`  // transition GOOD -> BAD
	PBadToGood  float64 `json:"pBadToGood"`  // transition BAD -> GOOD
	LossInGood  float64 `json:"lossInGood"`  // drop probability in GOOD state
	LossInBad   float64 `json:"lossInBad"`   // drop probability in BAD state
	ReorderProb float64 `json:"reorderProb"` // multi-path out-of-order probability
}

var Presets = map[string]Profile{
	"fiber-healthy": {
		Name: "fiber-healthy", BaseDelayMs: 1, JitterMs: 1,
		PGoodToBad: 0.0, PBadToGood: 1.0, LossInGood: 0.0, LossInBad: 0.0, ReorderProb: 0.0,
	},
	"fiber-degraded": {
		Name: "fiber-degraded", BaseDelayMs: 15, JitterMs: 40,
		PGoodToBad: 0.15, PBadToGood: 0.4, LossInGood: 0.01, LossInBad: 0.65, ReorderProb: 0.05,
	},
	"wireless-strong": {
		Name: "wireless-strong", BaseDelayMs: 8, JitterMs: 12,
		PGoodToBad: 0.05, PBadToGood: 0.7, LossInGood: 0.005, LossInBad: 0.25, ReorderProb: 0.05,
	},
	"wireless-weak": {
		Name: "wireless-weak", BaseDelayMs: 65, JitterMs: 180,
		PGoodToBad: 0.25, PBadToGood: 0.35, LossInGood: 0.03, LossInBad: 0.75, ReorderProb: 0.20,
	},
	"multipath-ecmp": {
		Name: "multipath-ecmp", BaseDelayMs: 10, JitterMs: 50,
		PGoodToBad: 0.08, PBadToGood: 0.6, LossInGood: 0.01, LossInBad: 0.30, ReorderProb: 0.55,
	},
}

type Simulator struct {
	Profile Profile
	InBad   bool
	rng     *prng.Mulberry32
}

func NewSimulator(p Profile, seed uint32) *Simulator {
	return &Simulator{Profile: p, rng: prng.New(seed)}
}

type Sample struct {
	DelayMs int  `json:"delayMs"`
	Drop    bool `json:"drop"`
	Reorder bool `json:"reorder"`
	BadLink bool `json:"badLink"`
}

func (s *Simulator) Step() Sample {
	if s.InBad {
		if s.rng.NextFloat() < s.Profile.PBadToGood {
			s.InBad = false
		}
	} else {
		if s.rng.NextFloat() < s.Profile.PGoodToBad {
			s.InBad = true
		}
	}

	lossP := s.Profile.LossInGood
	if s.InBad {
		lossP = s.Profile.LossInBad
	}

	delay := s.Profile.BaseDelayMs
	if s.Profile.JitterMs > 0 {
		delay += s.rng.IntRange(0, s.Profile.JitterMs)
	}
	if s.InBad {
		delay += s.Profile.BaseDelayMs + s.Profile.JitterMs
	}

	return Sample{
		DelayMs: delay,
		Drop:    s.rng.NextFloat() < lossP,
		Reorder: s.rng.NextFloat() < s.Profile.ReorderProb,
		BadLink: s.InBad,
	}
}
