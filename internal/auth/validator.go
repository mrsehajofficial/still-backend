package auth

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PGSessionValidator checks PostgreSQL for active (non-revoked, unexpired) sessions and devices.
type PGSessionValidator struct {
	pool *pgxpool.Pool
}

func NewPGSessionValidator(pool *pgxpool.Pool) *PGSessionValidator {
	return &PGSessionValidator{pool: pool}
}

func (v *PGSessionValidator) IsSessionActive(ctx context.Context, userID, deviceID, sessionID string) (bool, error) {
	if v.pool == nil {
		return true, nil
	}
	var ok bool
	err := v.pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM sessions s
			JOIN devices d ON d.id = s.device_id
			WHERE s.id = $1
			  AND s.user_id = $2
			  AND s.device_id = $3
			  AND s.revoked_at IS NULL
			  AND d.revoked_at IS NULL
			  AND s.expires_at > now()
			  AND (s.hard_expires_at IS NULL OR s.hard_expires_at > now())
		)
	`, sessionID, userID, deviceID).Scan(&ok)
	return ok, err
}

// SessionRevoker disconnects live realtime connections immediately when auth state is revoked.
type SessionRevoker interface {
	DisconnectDevice(userID, deviceID string)
	DisconnectUser(userID string)
	DisconnectOtherDevices(userID, keepDeviceID string)
}
