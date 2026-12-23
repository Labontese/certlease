package main

import (
	"context"
	"errors"
	"io"
	"time"
)

// A stub so that the tests compile; the next commit implements the
// command (03-14).
func init() {
	register(command{
		Name:    "breakglass",
		Summary: "offline break-glass key and certificates (init, sign)",
		Run: func(context.Context, []string, io.Writer, io.Writer) error {
			return errors.New("breakglass: not implemented")
		},
	})
}

var breakglassNow = time.Now
