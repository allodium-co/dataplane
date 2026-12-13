//go:build !cgo

package releasecli

func defaultPIVBackend() PIVBackend {
	return nil
}
