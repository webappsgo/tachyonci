package server

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pires/go-proxyproto"
	overlayi2p "github.com/webappsgo/tachyonci/src/i2p"
	"github.com/webappsgo/tachyonci/src/paths"
	overlaytor "github.com/webappsgo/tachyonci/src/tor"
)

func (s *Server) startOverlayServices() {
	torConfig := s.config.Server.Tor
	s.torManager = overlaytor.NewManager(s.ctx, overlaytor.Config{
		Enabled: torConfig.Enabled, Binary: torConfig.Binary, Expose: torConfig.Expose, ContactEmail: torConfig.ContactEmail,
		UseNetwork: torConfig.UseNetwork, AllowUserPreference: torConfig.AllowUserPreference,
		MaxCircuits: torConfig.MaxCircuits, StartupTimeout: torConfig.StartupTimeout,
		CircuitTimeout: torConfig.CircuitTimeout, BootstrapTimeout: torConfig.BootstrapTimeout,
		SafeLogging: torConfig.SafeLogging, MaxStreamsPerCircuit: torConfig.MaxStreamsPerCircuit,
		CloseCircuitOnStreamLimit: torConfig.CloseCircuitOnStreamLimit,
		BandwidthRate:             torConfig.BandwidthRate, BandwidthBurst: torConfig.BandwidthBurst,
		MaxMonthlyBandwidth: torConfig.MaxMonthlyBandwidth, NumIntroPoints: torConfig.NumIntroPoints,
		VirtualPort: torConfig.VirtualPort,
	}, overlaytor.Paths{Config: paths.ConfigDir(), Data: paths.DataDir(), Log: paths.LogDir()})
	if err := s.torManager.Start(); err != nil {
		log.Printf("WARN: Tor manager could not start: %v", err)
	} else {
		go s.notifyWhenTorAddressReady()
	}

	i2pConfig := s.config.Server.I2P
	s.i2pManager = overlayi2p.NewManager(s.ctx, overlayi2p.Config{
		Enabled: i2pConfig.Enabled, Binary: i2pConfig.Binary, SAMAddress: i2pConfig.SAMAddress,
		VirtualPort: i2pConfig.VirtualPort, InboundLength: i2pConfig.InboundLength,
		OutboundLength: i2pConfig.OutboundLength, InboundQuantity: i2pConfig.InboundQuantity,
		OutboundQuantity: i2pConfig.OutboundQuantity, SignatureType: i2pConfig.SignatureType,
		BootstrapTimeout: i2pConfig.BootstrapTimeout,
	}, overlayi2p.Paths{Config: paths.ConfigDir(), Data: paths.DataDir(), Log: paths.LogDir()})
	if err := s.i2pManager.Start(); err != nil {
		log.Printf("WARN: I2P manager could not start: %v", err)
	}
	go s.serveOverlayBackends()
}

func (s *Server) notifyWhenTorAddressReady() {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		status := s.torManager.Status()
		if status.State != "connected" || status.OnionAddress == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		previous, found, err := s.db.GetAppSecretValue(ctx, "tor_last_notified_address")
		if err == nil && (!found || previous != status.OnionAddress) {
			err = s.NotifyAdministrators(ctx, "tor_ready", "Tor address ready", status.OnionAddress, "/server/"+s.config.Server.AdminPath+"/network/tor", "", nil)
			if err == nil {
				err = s.db.SetAppSecretValue(ctx, "tor_last_notified_address", status.OnionAddress)
			}
		}
		cancel()
		if err != nil {
			log.Printf("WARN: Tor address notification failed: %v", err)
		}
		return
	}
}

// ScheduledOverlayHealth restarts a configured overlay provider after it reports an unavailable state.
func (s *Server) ScheduledOverlayHealth(ctx context.Context, tor bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if tor {
		if s.torManager == nil {
			return nil
		}
		state := s.torManager.Status().State
		if state == "unavailable" || state == "error" {
			return s.torManager.Restart()
		}
		return nil
	}
	if s.i2pManager == nil {
		return nil
	}
	state := s.i2pManager.Status().State
	if state == "unavailable" || state == "error" {
		return s.i2pManager.Restart()
	}
	return nil
}

func (s *Server) serveOverlayBackends() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var torListener, i2pListener net.Listener
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		if s.torManager != nil {
			listener := s.torManager.Listener()
			if listener != nil && listener != torListener {
				torListener = listener
				s.serveTorBackend(listener)
			}
		}
		if s.i2pManager != nil {
			listener := s.i2pManager.Listener()
			if listener != nil && listener != i2pListener {
				i2pListener = listener
				s.serveI2PBackend(listener)
			}
		}
	}
}

func (s *Server) serveTorBackend(listener net.Listener) {
	proxyListener := &proxyproto.Listener{
		Listener:   listener,
		ConnPolicy: proxyproto.TrustProxyHeaderFrom(net.ParseIP("127.0.0.1")),
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostname := ""
		if s.torManager != nil {
			hostname = s.torManager.Status().OnionAddress
		}
		info := overlayRequestInfo{kind: overlayRequestTor, circuitID: torCircuitID(r.RemoteAddr), hostname: hostname}
		request := r.Clone(context.WithValue(r.Context(), overlayRequestContextKey{}, info))
		request.Header = stripOverlayProxyHeaders(r.Header)
		s.runtimeHandler.ServeHTTP(w, request)
	})
	s.serveOverlayHTTP(proxyListener, handler)
}

func (s *Server) serveI2PBackend(listener net.Listener) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostname := ""
		if s.i2pManager != nil {
			hostname = s.i2pManager.Status().Address
		}
		info := overlayRequestInfo{kind: overlayRequestI2P, hostname: hostname}
		request := r.Clone(context.WithValue(r.Context(), overlayRequestContextKey{}, info))
		request.Header = stripOverlayProxyHeaders(r.Header)
		s.runtimeHandler.ServeHTTP(w, request)
	})
	s.serveOverlayHTTP(listener, handler)
}

func (s *Server) serveOverlayHTTP(listener net.Listener, handler http.Handler) {
	runtimeServer := &http.Server{
		Handler:           handler,
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	s.overlayServersMu.Lock()
	if s.overlayServers == nil {
		s.overlayServers = make(map[*http.Server]struct{})
	}
	s.overlayServers[runtimeServer] = struct{}{}
	s.overlayServersMu.Unlock()
	go func() {
		defer func() {
			s.overlayServersMu.Lock()
			delete(s.overlayServers, runtimeServer)
			s.overlayServersMu.Unlock()
		}()
		if err := runtimeServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) && s.ctx.Err() == nil {
			log.Printf("WARN: overlay HTTP listener stopped: %v", err)
		}
	}()
}

type overlayRequestContextKey struct{}

type overlayRequestKind uint8

const (
	overlayRequestTor overlayRequestKind = iota + 1
	overlayRequestI2P
)

type overlayRequestInfo struct {
	kind      overlayRequestKind
	circuitID string
	hostname  string
}

func overlayRequest(r *http.Request) (overlayRequestInfo, bool) {
	if r == nil {
		return overlayRequestInfo{}, false
	}
	info, ok := r.Context().Value(overlayRequestContextKey{}).(overlayRequestInfo)
	return info, ok
}

func overlayClientIdentity(info overlayRequestInfo) string {
	switch info.kind {
	case overlayRequestTor:
		if info.circuitID != "" {
			return "tor:" + info.circuitID
		}
		return "tor"
	case overlayRequestI2P:
		return "i2p"
	default:
		return ""
	}
}

func torCircuitID(remoteAddress string) string {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		return ""
	}
	address := net.ParseIP(strings.Trim(host, "[]"))
	if address == nil || address.To4() != nil {
		return ""
	}
	value := binary.BigEndian.Uint32(address.To16()[12:16])
	return strconv.FormatUint(uint64(value), 10)
}

func stripOverlayProxyHeaders(headers http.Header) http.Header {
	cleaned := headers.Clone()
	for name := range cleaned {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-i2p-") || strings.HasPrefix(lower, "x-forwarded-") || lower == "forwarded" || lower == "x-real-ip" || lower == "x-real-host" || lower == "x-original-host" || lower == "x-url-scheme" {
			cleaned.Del(name)
		}
	}
	return cleaned
}
