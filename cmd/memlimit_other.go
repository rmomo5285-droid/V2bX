//go:build !linux

package cmd

func detectEffectiveMemoryBytes() int64 {
	return 0
}
