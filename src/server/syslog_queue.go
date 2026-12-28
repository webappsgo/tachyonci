package server

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

const syslogQueueCapacity = 256

type syslogEvent struct {
	kind    string
	message string
}

var (
	syslogSecretAssignment = regexp.MustCompile(`(?i)(password|token|secret|api[_-]?key)=([^\s&,;]+)`)
	syslogSecretField      = regexp.MustCompile(`(?i)(["']?(?:password|token|secret|api[_-]?key)["']?\s*:\s*["']?)([^"'\s,;}\]]+)`)
	syslogURLCredential    = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@`)
)

func (l *requestLogger) forwardSyslog(kind, message string, settings config.SyslogConfig) {
	if l == nil || !settings.Enabled || settings.Address == "" || (kind == "debug" && !settings.ForwardDebug) {
		return
	}
	l.syslogStart.Do(func() {
		l.syslogQueue = make(chan syslogEvent, syslogQueueCapacity)
		l.syslogStop = make(chan struct{})
		l.syslogDone = make(chan struct{})
		go l.runSyslogQueue()
	})
	event := syslogEvent{kind: kind, message: redactSyslogMessage(message, l.configuredSyslogSecrets())}
	select {
	case <-l.syslogStop:
		return
	case l.syslogQueue <- event:
	default:
		l.syslogDropped.Add(1)
		l.warnSyslog("remote syslog queue is full; newest event dropped")
	}
}

func (l *requestLogger) runSyslogQueue() {
	defer close(l.syslogDone)
	for {
		select {
		case <-l.syslogStop:
			return
		case event := <-l.syslogQueue:
			settings := l.syslogConfig()
			if !settings.Enabled || event.kind == "debug" && !settings.ForwardDebug {
				continue
			}
			if err := writeSyslogWithRetry(event, settings); err != nil {
				l.warnSyslog("remote syslog delivery failed")
			}
		}
	}
}

func writeSyslogWithRetry(event syslogEvent, settings config.SyslogConfig) error {
	backoff := []time.Duration{200 * time.Millisecond, 500 * time.Millisecond, time.Second}
	var lastErr error
	for attempt := 0; attempt <= len(backoff); attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		lastErr = writeSyslogMessage(ctx, settings, event.kind, event.message)
		cancel()
		if lastErr == nil {
			return nil
		}
		if attempt == len(backoff) {
			break
		}
		time.Sleep(backoff[attempt])
	}
	return lastErr
}

func redactSyslogMessage(message string, secrets []string) string {
	message = syslogURLCredential.ReplaceAllString(message, `${1}xxxxx:xxxxx@`)
	message = syslogSecretAssignment.ReplaceAllString(message, "$1=xxxxx")
	message = syslogSecretField.ReplaceAllString(message, "${1}xxxxx")
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "xxxxx")
		}
	}
	return message
}

func (l *requestLogger) SetSyslogSecrets(secrets ...string) {
	if l == nil {
		return
	}
	l.configMu.Lock()
	l.syslogSecrets = append([]string(nil), secrets...)
	l.configMu.Unlock()
}

func (l *requestLogger) configuredSyslogSecrets() []string {
	l.configMu.RLock()
	defer l.configMu.RUnlock()
	return append([]string(nil), l.syslogSecrets...)
}

func (l *requestLogger) SyslogDroppedEvents() uint64 {
	if l == nil {
		return 0
	}
	return l.syslogDropped.Load()
}

func (l *requestLogger) warnSyslog(message string) {
	now := time.Now().Unix()
	previous := l.syslogWarnedAt.Load()
	if now-previous < 60 || !l.syslogWarnedAt.CompareAndSwap(previous, now) {
		return
	}
	_, _ = fmt.Fprintln(os.Stderr, "WARN: "+message)
}

func (l *requestLogger) stopSyslogQueue() {
	if l == nil {
		return
	}
	l.syslogStart.Do(func() {})
	if l.syslogStop == nil {
		return
	}
	select {
	case <-l.syslogStop:
	default:
		close(l.syslogStop)
	}
	<-l.syslogDone
}
