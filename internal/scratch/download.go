package scratch

import "errors"

const kindDownloadBytes = "download_bytes"

var ErrDailyDownloadLimit = errors.New("daily download limit reached")

func (m *Manager) ChargeDownload(host string, n, limit int64) error {
	err := m.charge(host, kindDownloadBytes, n, limit)
	if errors.Is(err, ErrDailyLimit) {
		return ErrDailyDownloadLimit
	}
	return err
}
