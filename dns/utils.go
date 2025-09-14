package dns

import (
	"bufio"
	"io"
)

func newBufferedWriter(w io.Writer) *bufio.Writer {
	buffWriter, ok := w.(*bufio.Writer)
	if ok {
		return buffWriter
	}
	return bufio.NewWriter(w)
}
