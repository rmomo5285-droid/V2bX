//go:build !linux

package cmd

func startDiagSignalHandler() func() { return func() {} }
