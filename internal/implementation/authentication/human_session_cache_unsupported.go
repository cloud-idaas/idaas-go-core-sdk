//go:build !darwin && !linux

package authentication

import (
	"context"
	"errors"
)

var errPrivateHumanCacheUnavailable = errors.New("private human session persistence is unavailable")

func readPrivateHumanCache(string) ([]byte, error) {
	return nil, errPrivateHumanCacheUnavailable
}

func writePrivateHumanCacheIf(context.Context, string, []byte, func() bool) error {
	return errPrivateHumanCacheUnavailable
}
