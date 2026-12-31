package auth

import "time"

// WebSessionDuration caps legacy browser sessions at 3 hours.
const WebSessionDuration = 3 * time.Hour

// capSessionTTLs enforces hard expiry strictly across token refreshes.
func capSessionTTLs(now time.Time, refreshTTL, accessTTL time.Duration, hardExpiresAt *time.Time, _ string) (time.Time, time.Duration, bool) {
	nextRefresh := now.Add(refreshTTL)
	nextAccess := accessTTL
	if hardExpiresAt != nil {
		remaining := time.Until(*hardExpiresAt)
		if !hardExpiresAt.After(now) || remaining <= 0 {
			return time.Time{}, 0, false
		}
		if hardExpiresAt.Before(nextRefresh) {
			nextRefresh = *hardExpiresAt
		}
		if remaining < nextAccess {
			nextAccess = remaining
		}
	}
	if nextAccess < time.Second {
		return time.Time{}, 0, false
	}
	return nextRefresh, nextAccess, true
}
