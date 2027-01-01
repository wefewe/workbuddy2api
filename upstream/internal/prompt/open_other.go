//go:build !unix

package prompt

import "os"

const promptReadFlags = os.O_RDONLY
