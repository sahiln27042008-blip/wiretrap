package prng

// Mulberry32 is a deterministic 32-bit seeded PRNG ported from DISTRIB
// so every network, clock, and fault decision is 100% replayable from one seed.
type Mulberry32 struct {
	state uint32
}

func New(seed uint32) *Mulberry32 {
	return &Mulberry32{state: seed}
}

func (m *Mulberry32) NextFloat() float64 {
	m.state += 0x6d2b79f5
	t := m.state
	t = (t ^ (t >> 15)) * (t | 1)
	t ^= t + (t^(t>>7))*(t|61)
	return float64(t^(t>>14)) / 4294967296.0
}

func (m *Mulberry32) IntRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + int(m.NextFloat()*float64(hi-lo+1))
}
