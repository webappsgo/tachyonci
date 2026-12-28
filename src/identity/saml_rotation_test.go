package identity

import (
	"crypto/tls"
	"testing"
	"time"
)

func TestRotateSAMLSPKeypairStagesAndPromotesWithSevenDayOverlap(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	certificate, privateKey, err := generateSAMLSPKeypair(8*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	autoGenerate := true
	config := &SAMLConfig{AutoGenerateCert: &autoGenerate, CertExpiryDays: 100, SPCertificatePEM: certificate, SPPrivateKeyPEM: privateKey}
	changed, err := RotateSAMLSPKeypair(config, now)
	if err != nil || !changed {
		t.Fatalf("stage rotation = (%t, %v), want a staged keypair", changed, err)
	}
	if config.SPCertificatePEM != certificate || config.SPPrivateKeyPEM != privateKey {
		t.Fatal("staging changed the active keypair")
	}
	if _, err := tls.X509KeyPair([]byte(config.SPCertificatePEMNext), []byte(config.SPPrivateKeyPEMNext)); err != nil {
		t.Fatalf("staged keypair is invalid: %v", err)
	}
	promoteAt, err := time.Parse(time.RFC3339, config.SPPromoteAt)
	if err != nil || !promoteAt.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("promotion time = %q, err=%v", config.SPPromoteAt, err)
	}
	changed, err = RotateSAMLSPKeypair(config, promoteAt.Add(-time.Second))
	if err != nil || changed || config.SPCertificatePEM != certificate {
		t.Fatalf("early promotion = (%t, %v), active cert changed=%t", changed, err, config.SPCertificatePEM != certificate)
	}
	nextCertificate, nextPrivateKey := config.SPCertificatePEMNext, config.SPPrivateKeyPEMNext
	changed, err = RotateSAMLSPKeypair(config, promoteAt)
	if err != nil || !changed || config.SPCertificatePEM != nextCertificate || config.SPPrivateKeyPEM != nextPrivateKey {
		t.Fatalf("promotion = (%t, %v), active certificate changed=%t", changed, err, config.SPCertificatePEM == nextCertificate)
	}
	if config.SPCertificatePEMNext != "" || config.SPPrivateKeyPEMNext != "" || config.SPPromoteAt != "" {
		t.Fatalf("staged rotation fields remained after promotion: %+v", config)
	}
}

func TestRotateSAMLSPKeypairRecoversInterruptedStagingAndDropsOrphanCertificate(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	_, stagedKey, err := GenerateSAMLSPKeypair(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	autoGenerate := true
	config := &SAMLConfig{AutoGenerateCert: &autoGenerate, CertExpiryDays: 365, SPPrivateKeyPEMNext: stagedKey}
	changed, err := RotateSAMLSPKeypair(config, now)
	if err != nil || !changed || config.SPCertificatePEMNext == "" || config.SPPromoteAt != now.Add(7*24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("recover incomplete stage = (%t, %v), fields=%+v", changed, err, config)
	}
	config.SPPrivateKeyPEMNext = ""
	changed, err = RotateSAMLSPKeypair(config, now)
	if err != nil || !changed || config.SPCertificatePEMNext != "" || config.SPPromoteAt != "" {
		t.Fatalf("drop orphan certificate = (%t, %v), fields=%+v", changed, err, config)
	}
	oldCertificate, _, err := GenerateSAMLSPKeypair(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	nextCertificate, nextPrivateKey, err := GenerateSAMLSPKeypair(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	config = &SAMLConfig{
		AutoGenerateCert: &autoGenerate, CertExpiryDays: 365,
		SPCertificatePEM: oldCertificate, SPPrivateKeyPEM: nextPrivateKey,
		SPCertificatePEMNext: nextCertificate, SPPromoteAt: now.Format(time.RFC3339),
	}
	changed, err = RotateSAMLSPKeypair(config, now)
	if err != nil || !changed || config.SPCertificatePEM != nextCertificate || config.SPCertificatePEMNext != "" || config.SPPromoteAt != "" {
		t.Fatalf("recover interrupted promotion = (%t, %v), fields=%+v", changed, err, config)
	}
}

func TestRotateSAMLSPKeypairSkipsOperatorManagedAndUnexpiredCertificates(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	certificate, privateKey, err := GenerateSAMLSPKeypair(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	operatorManaged := false
	config := &SAMLConfig{AutoGenerateCert: &operatorManaged, SPCertificatePEM: certificate, SPPrivateKeyPEM: privateKey}
	if changed, err := RotateSAMLSPKeypair(config, now); err != nil || changed {
		t.Fatalf("operator-managed rotation = (%t, %v), want no change", changed, err)
	}
	config.AutoGenerateCert = nil
	config.CertExpiryDays = 365
	if changed, err := RotateSAMLSPKeypair(config, now); err != nil || changed {
		t.Fatalf("unexpired generated certificate rotation = (%t, %v), want no change", changed, err)
	}
}
