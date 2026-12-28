package user

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"
)

type userTokenDelivery struct {
	userID    int
	value     string
	expiresAt time.Time
}

func (s *Service) CreateTokenDelivery(userID int, value string) (string, error) {
	if userID < 1 || len(value) != 36 || value[:4] != "usr_" {
		return "", errors.New("invalid user token delivery")
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	handle := base64.RawURLEncoding.EncodeToString(random[:])
	now := time.Now()
	s.tokenDeliveryMu.Lock()
	defer s.tokenDeliveryMu.Unlock()
	if s.tokenDeliveries == nil {
		s.tokenDeliveries = make(map[string]userTokenDelivery)
	}
	for key, delivery := range s.tokenDeliveries {
		if !now.Before(delivery.expiresAt) {
			delete(s.tokenDeliveries, key)
		}
	}
	if len(s.tokenDeliveries) >= 1000 {
		return "", errors.New("user token delivery capacity reached")
	}
	s.tokenDeliveries[handle] = userTokenDelivery{userID: userID, value: value, expiresAt: now.Add(time.Minute)}
	return handle, nil
}

func (s *Service) ConsumeTokenDelivery(userID int, handle string) (string, bool) {
	s.tokenDeliveryMu.Lock()
	defer s.tokenDeliveryMu.Unlock()
	delivery, ok := s.tokenDeliveries[handle]
	delete(s.tokenDeliveries, handle)
	if !ok || delivery.userID != userID || !time.Now().Before(delivery.expiresAt) {
		return "", false
	}
	return delivery.value, true
}
