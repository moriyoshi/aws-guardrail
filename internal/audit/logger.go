package audit

import (
	"encoding/json"
	"io"
	"os"
	"sync"
)

// Logger writes structured JSONL audit entries.
type Logger struct {
	mu      sync.Mutex
	w       io.Writer
	enabled bool
}

// NewLoggerWithWriter creates an audit logger that writes to the given writer.
func NewLoggerWithWriter(w io.Writer) *Logger {
	return &Logger{w: w, enabled: true}
}

// NewLogger creates an audit logger. output can be "stderr", "stdout", or a file path.
func NewLogger(enabled bool, output string) (*Logger, error) {
	if !enabled {
		return &Logger{enabled: false}, nil
	}

	var w io.Writer
	switch output {
	case "stderr", "":
		w = os.Stderr
	case "stdout":
		w = os.Stdout
	default:
		f, err := os.OpenFile(output, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			return nil, err
		}
		w = f
	}

	return &Logger{w: w, enabled: true}, nil
}

// Close closes the underlying writer if it implements io.Closer (e.g., a file).
func (l *Logger) Close() error {
	if closer, ok := l.w.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// Log writes an audit entry.
func (l *Logger) Log(entry Entry) {
	if !l.enabled {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	data = append(data, '\n')
	l.w.Write(data)
}
