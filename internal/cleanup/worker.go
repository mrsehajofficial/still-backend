package cleanup

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Worker runs periodic retention hygiene (expired sessions, consumed prekeys, stale upload tickets, .part files, expired tokens).
type Worker struct {
	pool           *pgxpool.Pool
	blobDir        string
	interval       time.Duration
	log            *slog.Logger
	verifyExternal func(ctx context.Context, objectKey string, expectedSize int64) (bool, error)
}

func NewWorker(pool *pgxpool.Pool, blobDir string, interval time.Duration, log *slog.Logger) *Worker {
	if interval <= 0 {
		interval = time.Hour
	}
	return &Worker{pool: pool, blobDir: blobDir, interval: interval, log: log}
}

// SetExternalUploadVerifier checks direct-to-S3/R2 uploads before expiring
// unconfirmed attachment rows so valid unread media is promoted instead of deleted.
func (w *Worker) SetExternalUploadVerifier(fn func(ctx context.Context, objectKey string, expectedSize int64) (bool, error)) {
	w.verifyExternal = fn
}

func (w *Worker) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(w.interval)
		defer ticker.Stop()
		// Run shortly after startup, then hourly.
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
			w.RunOnce(ctx)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				w.RunOnce(ctx)
			}
		}
	}()
}

func (w *Worker) RunOnce(ctx context.Context) {
	if w.pool != nil {
		r1, _ := w.pool.Exec(ctx, `
			DELETE FROM sessions
			WHERE (revoked_at IS NOT NULL AND revoked_at < now() - interval '30 days')
			   OR (expires_at < now() - interval '7 days')
		`)
		r2, _ := w.pool.Exec(ctx, `
			DELETE FROM prekeys
			WHERE consumed_at IS NOT NULL AND consumed_at < now() - interval '30 days'
		`)
		var staleAttachmentsDeleted int64
		if w.verifyExternal != nil {
			rows, qErr := w.pool.Query(ctx, `
				SELECT object_key, size_bytes FROM attachments
				WHERE uploaded_at IS NULL AND created_at < now() - interval '24 hours'
				LIMIT 200
			`)
			if qErr == nil {
				type pending struct {
					key  string
					size int64
				}
				var items []pending
				for rows.Next() {
					var p pending
					if rows.Scan(&p.key, &p.size) == nil {
						items = append(items, p)
					}
				}
				rows.Close()
				for _, it := range items {
					ok, vErr := w.verifyExternal(ctx, it.key, it.size)
					if vErr != nil {
						continue // transient storage outage: keep row until next pass
					}
					if ok {
						_, _ = w.pool.Exec(ctx, `UPDATE attachments SET uploaded_at = now() WHERE object_key = $1 AND uploaded_at IS NULL`, it.key)
					} else {
						tag, _ := w.pool.Exec(ctx, `DELETE FROM attachments WHERE object_key = $1 AND uploaded_at IS NULL`, it.key)
						staleAttachmentsDeleted += tag.RowsAffected()
					}
				}
			}
		} else {
			r3, _ := w.pool.Exec(ctx, `
				DELETE FROM attachments
				WHERE uploaded_at IS NULL AND created_at < now() - interval '24 hours'
			`)
			staleAttachmentsDeleted = r3.RowsAffected()
		}
		r4, _ := w.pool.Exec(ctx, `
			DELETE FROM email_tokens
			WHERE expires_at < now() OR (used_at IS NOT NULL AND used_at < now() - interval '7 days')
		`)
		r5, _ := w.pool.Exec(ctx, `
			DELETE FROM qr_login_challenges
			WHERE expires_at < now() - interval '10 minutes'
		`)
		r6, _ := w.pool.Exec(ctx, `
			DELETE FROM pending_registrations
			WHERE expires_at < now()
		`)
		if w.log != nil {
			w.log.Info("cleanup_pass_complete",
				"sessions_deleted", r1.RowsAffected(),
				"prekeys_deleted", r2.RowsAffected(),
				"stale_attachments_deleted", staleAttachmentsDeleted,
				"email_tokens_deleted", r4.RowsAffected(),
				"qr_challenges_deleted", r5.RowsAffected(),
				"pending_regs_deleted", r6.RowsAffected(),
			)
		}
	}
	if w.blobDir != "" {
		entries, err := os.ReadDir(w.blobDir)
		if err == nil {
			cutoff := time.Now().Add(-24 * time.Hour)
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") {
					continue
				}
				info, iErr := e.Info()
				if iErr == nil && info.ModTime().Before(cutoff) {
					_ = os.Remove(filepath.Join(w.blobDir, e.Name()))
				}
			}
		}
	}
}
