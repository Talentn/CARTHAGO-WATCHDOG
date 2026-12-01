package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

const driverListCols = `session_id, player_hash, trust_level, status, reason, overflowed, test_signing, flagged, drivers, received_ms`

func scanDriverList(tenant string, row pgx.Row) (*DriverList, error) {
	d := DriverList{TenantID: tenant}
	var drivers string
	var received int64
	if err := row.Scan(&d.SessionID, &d.PlayerHash, &d.TrustLevel, &d.Status, &d.Reason, &d.Overflowed, &d.TestSigning, &d.Flagged, &drivers, &received); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := json.Unmarshal([]byte(drivers), &d.Drivers); err != nil {
		return nil, err
	}
	d.ReceivedAt = fromMS(received)
	return &d, nil
}

func (s *Postgres) PutDriverList(ctx context.Context, d *DriverList) error {
	drivers, err := json.Marshal(append([]ListedDriver{}, d.Drivers...))
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO session_drivers (tenant_id, `+driverListCols+`) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (tenant_id, session_id) DO UPDATE SET seq = DEFAULT, player_hash = excluded.player_hash, trust_level = excluded.trust_level,
			status = excluded.status, reason = excluded.reason, overflowed = excluded.overflowed, test_signing = excluded.test_signing,
			flagged = excluded.flagged, drivers = excluded.drivers, received_ms = excluded.received_ms`,
		d.TenantID, d.SessionID, d.PlayerHash, d.TrustLevel, d.Status, d.Reason, d.Overflowed, d.TestSigning, d.Flagged, string(drivers), ms(d.ReceivedAt))
	return err
}

func (s *Postgres) SessionDriverList(ctx context.Context, tenant, sessionID string) (*DriverList, error) {
	return scanDriverList(tenant, s.pool.QueryRow(ctx, `SELECT `+driverListCols+` FROM session_drivers WHERE tenant_id = $1 AND session_id = $2`, tenant, sessionID))
}

func (s *Postgres) LatestDriverList(ctx context.Context, tenant, playerHash string) (*DriverList, error) {
	return scanDriverList(tenant, s.pool.QueryRow(ctx,
		`SELECT `+driverListCols+` FROM session_drivers WHERE tenant_id = $1 AND player_hash = $2 ORDER BY received_ms DESC, seq DESC LIMIT 1`, tenant, playerHash))
}

func (s *Postgres) UnattestedPool(ctx context.Context, tenant string) (bool, error) {
	var on bool
	err := s.pool.QueryRow(ctx, `SELECT unattested_pool FROM attestation_settings WHERE tenant_id = $1`, tenant).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return on, err
}

func (s *Postgres) SetUnattestedPool(ctx context.Context, tenant string, on bool) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO attestation_settings (tenant_id, unattested_pool) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET unattested_pool = excluded.unattested_pool`, tenant, on)
	return err
}
