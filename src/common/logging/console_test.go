package logging

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type concurrentWriter struct {
	active   atomic.Int32
	overlaps atomic.Int32
	writes   atomic.Int32
}

func (writer *concurrentWriter) Write(data []byte) (int, error) {
	if writer.active.Add(1) > 1 {
		writer.overlaps.Add(1)
	}
	time.Sleep(time.Millisecond)
	writer.writes.Add(1)
	writer.active.Add(-1)
	return len(data), nil
}

type failingWriter struct{ err error }

func (writer failingWriter) Write([]byte) (int, error) { return 0, writer.err }

func TestWriterSerializesConcurrentCalls(t *testing.T) {
	inner := &concurrentWriter{}
	writer := Writer(inner)
	const count = 32
	var wait sync.WaitGroup
	wait.Add(count)
	for range count {
		go func() {
			defer wait.Done()
			if _, err := writer.Write([]byte("log")); err != nil {
				t.Errorf("Write() error = %v", err)
			}
		}()
	}
	wait.Wait()
	if got := inner.overlaps.Load(); got != 0 {
		t.Fatalf("concurrent writes overlapped %d times", got)
	}
	if got := inner.writes.Load(); got != count {
		t.Fatalf("writes = %d, want %d", got, count)
	}
}

func TestWriterPropagatesUnderlyingError(t *testing.T) {
	want := errors.New("write failed")
	if _, err := Writer(failingWriter{err: want}).Write([]byte("log")); !errors.Is(err, want) {
		t.Fatalf("Write() error = %v, want %v", err, want)
	}
}
