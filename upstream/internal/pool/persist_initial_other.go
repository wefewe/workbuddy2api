//go:build !windows

package pool

import "os"

func publishNewStateFile(tmp, path string) error {
	return os.Link(tmp, path)
}
