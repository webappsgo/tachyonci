package logging

import (
	"io"
	"sync"
)

// ConsoleMu serializes user-facing console output, including complete banners.
var ConsoleMu sync.Mutex

type lockedWriter struct{ writer io.Writer }

func (writer lockedWriter) Write(data []byte) (int, error) {
	ConsoleMu.Lock()
	defer ConsoleMu.Unlock()
	return writer.writer.Write(data)
}

func Writer(writer io.Writer) io.Writer { return lockedWriter{writer: writer} }
