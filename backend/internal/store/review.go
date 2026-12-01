package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// Community review (internal/review): players watch the anonymised replay of a
// suspicious match and give a verdict. What is kept here is advice for the studio's
// reviewers; nothing reads it to ban, to pool or to teach the Oracle.

type ReviewSettings struct {
	Enabled      bool
	Quorum       int
	Agreement    float64
	ReportWeight float64
}

func DefaultReviewSettings() ReviewSettings {
	return ReviewSettings{Quorum: 5, Agreement: 0.7, ReportWeight: 1.0}
}

const (
	ReviewOpen      = "open"
	ReviewDecided   = "decided"
	ReviewUndecided = "undecided"

	ReviewSourceOracle      = "oracle"
	ReviewSourceReports     = "reports"
	ReviewSourceFinding     = "finding"
	ReviewSourceCalibration = "calibration"

	ReviewConfirmed = "confirmed"
	ReviewDismissed = "dismissed"

	ReviewCorrect = "correct"
	ReviewWrong   = "wrong"
)

type ReviewCase struct {
	ID          int64
	TenantID    string
	MatchID     string
	Suspect     string
	Source      string
	Calibration bool
	Expected    string
	State       string
	Verdict     string
	Kind        string
	Agreement   float64
	CreatedAt   time.Time
	ClosedAt    time.Time
	Decision    string
	DecidedBy   string
	DecidedAt   time.Time
}

type ReviewAssignment struct {
	ID          int64
	TenantID    string
	CaseID      int64
	Reviewer    string
	Suspect     string
	Calibration bool
	AssignedAt  time.Time
	ExpiresAt   time.Time
	Verdict     string
	Weight      float64
	VotedAt     time.Time
	Outcome     string
}

type ReviewBadge struct {
	Reviewer    string
	Badge       string
	EarnedAt    time.Time
	DeliveredAt time.Time
}

type ReviewCaseFilter struct {
	State       string
	Calibration int
	Limit       int
}

type ReviewAssignmentFilter struct {
	CaseID   int64
	Reviewer string
	Limit    int
}

type ReviewStore interface {
	ReviewSettings(ctx context.Context, tenant string) (ReviewSettings, error)
	PutReviewSettings(ctx context.Context, tenant string, s ReviewSettings, at time.Time) error
	AddReviewCase(ctx context.Context, c *ReviewCase) (bool, error)
	GetReviewCase(ctx context.Context, tenant string, id int64) (*ReviewCase, error)
	ListReviewCases(ctx context.Context, tenant string, f ReviewCaseFilter) ([]ReviewCase, error)
	UpdateReviewCase(ctx context.Context, c *ReviewCase) error
	AddReviewAssignment(ctx context.Context, a *ReviewAssignment) error
	GetReviewAssignment(ctx context.Context, tenant string, id int64) (*ReviewAssignment, error)
	ListReviewAssignments(ctx context.Context, tenant string, f ReviewAssignmentFilter) ([]ReviewAssignment, error)
	ExtendReviewAssignment(ctx context.Context, tenant string, id int64, expires time.Time) error
	CastReviewVerdict(ctx context.Context, tenant string, id int64, verdict string, weight float64, outcome string, at time.Time) (bool, error)
	SetReviewOutcome(ctx context.Context, tenant string, id int64, outcome string) error
	AddReviewBadge(ctx context.Context, tenant, reviewer, badge string, at time.Time) (bool, error)
	ListReviewBadges(ctx context.Context, tenant, reviewer string, onlyNew bool, limit int) ([]ReviewBadge, error)
	AckReviewBadges(ctx context.Context, tenant, reviewer string, badges []string, at time.Time) (int, error)
}

var (
	_ ReviewStore = (*Postgres)(nil)
	_ ReviewStore = (*Memory)(nil)
)

func timeOrZero(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return fromMS(v)
}

func (s *Postgres) ReviewSettings(ctx context.Context, tenant string) (ReviewSettings, error) {
	out := DefaultReviewSettings()
	err := s.pool.QueryRow(ctx, `SELECT enabled, quorum, agreement, report_weight FROM review_settings WHERE tenant_id = $1`, tenant).
		Scan(&out.Enabled, &out.Quorum, &out.Agreement, &out.ReportWeight)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	return out, err
}

func (s *Postgres) PutReviewSettings(ctx context.Context, tenant string, v ReviewSettings, at time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO review_settings (tenant_id, enabled, quorum, agreement, report_weight, updated_ms) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (tenant_id) DO UPDATE SET enabled = excluded.enabled, quorum = excluded.quorum, agreement = excluded.agreement,
			report_weight = excluded.report_weight, updated_ms = excluded.updated_ms`, tenant, v.Enabled, v.Quorum, v.Agreement, v.ReportWeight, ms(at))
	return err
}

func (s *Postgres) AddReviewCase(ctx context.Context, c *ReviewCase) (bool, error) {
	if c.State == "" {
		c.State = ReviewOpen
	}
	err := s.pool.QueryRow(ctx, `INSERT INTO review_cases (tenant_id, match_id, suspect, source, calibration, expected, state, created_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (tenant_id, match_id, suspect) DO NOTHING RETURNING id`,
		c.TenantID, c.MatchID, c.Suspect, c.Source, c.Calibration, c.Expected, c.State, ms(c.CreatedAt)).Scan(&c.ID)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	err = s.pool.QueryRow(ctx, `SELECT id FROM review_cases WHERE tenant_id = $1 AND match_id = $2 AND suspect = $3`, c.TenantID, c.MatchID, c.Suspect).Scan(&c.ID)
	return false, err
}

const reviewCaseColumns = `id, match_id, suspect, source, calibration, expected, state, verdict, kind, agreement, created_ms, closed_ms, decision, decided_by, decided_ms`

func scanReviewCase(row interface{ Scan(...any) error }, tenant string) (ReviewCase, error) {
	c := ReviewCase{TenantID: tenant}
	var created, closed, decided int64
	err := row.Scan(&c.ID, &c.MatchID, &c.Suspect, &c.Source, &c.Calibration, &c.Expected, &c.State, &c.Verdict, &c.Kind, &c.Agreement, &created, &closed, &c.Decision, &c.DecidedBy, &decided)
	c.CreatedAt, c.ClosedAt, c.DecidedAt = fromMS(created), timeOrZero(closed), timeOrZero(decided)
	return c, err
}

func (s *Postgres) GetReviewCase(ctx context.Context, tenant string, id int64) (*ReviewCase, error) {
	c, err := scanReviewCase(s.pool.QueryRow(ctx, `SELECT `+reviewCaseColumns+` FROM review_cases WHERE tenant_id = $1 AND id = $2`, tenant, id), tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Postgres) ListReviewCases(ctx context.Context, tenant string, f ReviewCaseFilter) ([]ReviewCase, error) {
	q, args := `SELECT `+reviewCaseColumns+` FROM review_cases WHERE tenant_id = $1`, []any{tenant}
	if f.State != "" {
		args = append(args, f.State)
		q += fmt.Sprintf(` AND state = $%d`, len(args))
	}
	if f.Calibration != 0 {
		args = append(args, f.Calibration > 0)
		q += fmt.Sprintf(` AND calibration = $%d`, len(args))
	}
	args = append(args, limitOr(f.Limit, 500))
	rows, err := s.pool.Query(ctx, q+fmt.Sprintf(` ORDER BY created_ms, id LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReviewCase
	for rows.Next() {
		c, err := scanReviewCase(rows, tenant)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Postgres) UpdateReviewCase(ctx context.Context, c *ReviewCase) error {
	res, err := s.pool.Exec(ctx, `UPDATE review_cases SET state = $1, verdict = $2, kind = $3, agreement = $4, closed_ms = $5, decision = $6, decided_by = $7, decided_ms = $8
		WHERE tenant_id = $9 AND id = $10`, c.State, c.Verdict, c.Kind, c.Agreement, msOrZero(c.ClosedAt), c.Decision, c.DecidedBy, msOrZero(c.DecidedAt), c.TenantID, c.ID)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Postgres) AddReviewAssignment(ctx context.Context, a *ReviewAssignment) error {
	err := s.pool.QueryRow(ctx, `INSERT INTO review_assignments (tenant_id, case_id, reviewer, suspect, calibration, assigned_ms, expires_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (tenant_id, case_id, reviewer) DO NOTHING RETURNING id`,
		a.TenantID, a.CaseID, a.Reviewer, a.Suspect, a.Calibration, ms(a.AssignedAt), ms(a.ExpiresAt)).Scan(&a.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	return err
}

const reviewAssignmentColumns = `id, case_id, reviewer, suspect, calibration, assigned_ms, expires_ms, verdict, weight, voted_ms, outcome`

func scanReviewAssignment(row interface{ Scan(...any) error }, tenant string) (ReviewAssignment, error) {
	a := ReviewAssignment{TenantID: tenant}
	var assigned, expires, voted int64
	err := row.Scan(&a.ID, &a.CaseID, &a.Reviewer, &a.Suspect, &a.Calibration, &assigned, &expires, &a.Verdict, &a.Weight, &voted, &a.Outcome)
	a.AssignedAt, a.ExpiresAt, a.VotedAt = fromMS(assigned), fromMS(expires), timeOrZero(voted)
	return a, err
}

func (s *Postgres) GetReviewAssignment(ctx context.Context, tenant string, id int64) (*ReviewAssignment, error) {
	a, err := scanReviewAssignment(s.pool.QueryRow(ctx, `SELECT `+reviewAssignmentColumns+` FROM review_assignments WHERE tenant_id = $1 AND id = $2`, tenant, id), tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Postgres) ListReviewAssignments(ctx context.Context, tenant string, f ReviewAssignmentFilter) ([]ReviewAssignment, error) {
	q, args := `SELECT `+reviewAssignmentColumns+` FROM review_assignments WHERE tenant_id = $1`, []any{tenant}
	if f.CaseID != 0 {
		args = append(args, f.CaseID)
		q += fmt.Sprintf(` AND case_id = $%d`, len(args))
	}
	if f.Reviewer != "" {
		args = append(args, f.Reviewer)
		q += fmt.Sprintf(` AND reviewer = $%d`, len(args))
	}
	args = append(args, limitOr(f.Limit, 5000))
	rows, err := s.pool.Query(ctx, q+fmt.Sprintf(` ORDER BY assigned_ms, id LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReviewAssignment
	for rows.Next() {
		a, err := scanReviewAssignment(rows, tenant)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Postgres) ExtendReviewAssignment(ctx context.Context, tenant string, id int64, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE review_assignments SET expires_ms = $1 WHERE tenant_id = $2 AND id = $3 AND verdict = ''`, ms(expires), tenant, id)
	return err
}

func (s *Postgres) CastReviewVerdict(ctx context.Context, tenant string, id int64, verdict string, weight float64, outcome string, at time.Time) (bool, error) {
	res, err := s.pool.Exec(ctx, `UPDATE review_assignments SET verdict = $1, weight = $2, outcome = $3, voted_ms = $4 WHERE tenant_id = $5 AND id = $6 AND verdict = ''`,
		verdict, weight, outcome, ms(at), tenant, id)
	if err != nil {
		return false, err
	}
	return res.RowsAffected() == 1, nil
}

func (s *Postgres) SetReviewOutcome(ctx context.Context, tenant string, id int64, outcome string) error {
	_, err := s.pool.Exec(ctx, `UPDATE review_assignments SET outcome = $1 WHERE tenant_id = $2 AND id = $3 AND verdict <> ''`, outcome, tenant, id)
	return err
}

func (s *Postgres) AddReviewBadge(ctx context.Context, tenant, reviewer, badge string, at time.Time) (bool, error) {
	res, err := s.pool.Exec(ctx, `INSERT INTO review_badges (tenant_id, reviewer, badge, earned_ms) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, reviewer, badge) DO NOTHING`, tenant, reviewer, badge, ms(at))
	if err != nil {
		return false, err
	}
	return res.RowsAffected() == 1, nil
}

func (s *Postgres) ListReviewBadges(ctx context.Context, tenant, reviewer string, onlyNew bool, limit int) ([]ReviewBadge, error) {
	q, args := `SELECT reviewer, badge, earned_ms, delivered_ms FROM review_badges WHERE tenant_id = $1`, []any{tenant}
	if reviewer != "" {
		args = append(args, reviewer)
		q += fmt.Sprintf(` AND reviewer = $%d`, len(args))
	}
	if onlyNew {
		q += ` AND delivered_ms = 0`
	}
	args = append(args, limitOr(limit, 500))
	rows, err := s.pool.Query(ctx, q+fmt.Sprintf(` ORDER BY earned_ms, reviewer, badge LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReviewBadge
	for rows.Next() {
		var b ReviewBadge
		var earned, delivered int64
		if err := rows.Scan(&b.Reviewer, &b.Badge, &earned, &delivered); err != nil {
			return nil, err
		}
		b.EarnedAt, b.DeliveredAt = fromMS(earned), timeOrZero(delivered)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Postgres) AckReviewBadges(ctx context.Context, tenant, reviewer string, badges []string, at time.Time) (int, error) {
	if len(badges) == 0 {
		return 0, nil
	}
	res, err := s.pool.Exec(ctx, `UPDATE review_badges SET delivered_ms = $1 WHERE tenant_id = $2 AND reviewer = $3 AND delivered_ms = 0 AND badge = ANY($4)`,
		ms(at), tenant, reviewer, badges)
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected()), nil
}

type memReview struct {
	settings    map[string]ReviewSettings
	cases       []ReviewCase
	assignments []ReviewAssignment
	badges      []memBadge
	caseSeq     int64
	assignSeq   int64
}

type memBadge struct {
	tenant string
	ReviewBadge
}

func (m *Memory) rev() *memReview {
	if m.review == nil {
		m.review = &memReview{settings: map[string]ReviewSettings{}}
	}
	return m.review
}

func (m *Memory) ReviewSettings(_ context.Context, tenant string) (ReviewSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.rev().settings[tenant]; ok {
		return s, nil
	}
	return DefaultReviewSettings(), nil
}

func (m *Memory) PutReviewSettings(_ context.Context, tenant string, s ReviewSettings, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rev().settings[tenant] = s
	return nil
}

func (m *Memory) AddReviewCase(_ context.Context, c *ReviewCase) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.rev()
	for _, old := range t.cases {
		if old.TenantID == c.TenantID && old.MatchID == c.MatchID && old.Suspect == c.Suspect {
			c.ID = old.ID
			return false, nil
		}
	}
	if c.State == "" {
		c.State = ReviewOpen
	}
	t.caseSeq++
	c.ID = t.caseSeq
	t.cases = append(t.cases, *c)
	return true, nil
}

func (m *Memory) GetReviewCase(_ context.Context, tenant string, id int64) (*ReviewCase, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.rev().cases {
		if c.TenantID == tenant && c.ID == id {
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ListReviewCases(_ context.Context, tenant string, f ReviewCaseFilter) ([]ReviewCase, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ReviewCase
	for _, c := range m.rev().cases {
		if c.TenantID != tenant || (f.State != "" && c.State != f.State) || (f.Calibration > 0 && !c.Calibration) || (f.Calibration < 0 && c.Calibration) {
			continue
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	if n := limitOr(f.Limit, 500); len(out) > n {
		out = out[:n]
	}
	return out, nil
}

func (m *Memory) UpdateReviewCase(_ context.Context, c *ReviewCase) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.rev()
	for i := range t.cases {
		if old := &t.cases[i]; old.TenantID == c.TenantID && old.ID == c.ID {
			old.State, old.Verdict, old.Kind, old.Agreement, old.ClosedAt = c.State, c.Verdict, c.Kind, c.Agreement, c.ClosedAt
			old.Decision, old.DecidedBy, old.DecidedAt = c.Decision, c.DecidedBy, c.DecidedAt
			return nil
		}
	}
	return ErrNotFound
}

func (m *Memory) AddReviewAssignment(_ context.Context, a *ReviewAssignment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.rev()
	for _, old := range t.assignments {
		if old.TenantID == a.TenantID && old.CaseID == a.CaseID && old.Reviewer == a.Reviewer {
			return ErrConflict
		}
	}
	t.assignSeq++
	a.ID = t.assignSeq
	t.assignments = append(t.assignments, *a)
	return nil
}

func (m *Memory) assignment(tenant string, id int64) *ReviewAssignment {
	t := m.rev()
	for i := range t.assignments {
		if t.assignments[i].TenantID == tenant && t.assignments[i].ID == id {
			return &t.assignments[i]
		}
	}
	return nil
}

func (m *Memory) GetReviewAssignment(_ context.Context, tenant string, id int64) (*ReviewAssignment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.assignment(tenant, id); a != nil {
		c := *a
		return &c, nil
	}
	return nil, ErrNotFound
}

func (m *Memory) ListReviewAssignments(_ context.Context, tenant string, f ReviewAssignmentFilter) ([]ReviewAssignment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ReviewAssignment
	for _, a := range m.rev().assignments {
		if a.TenantID != tenant || (f.CaseID != 0 && a.CaseID != f.CaseID) || (f.Reviewer != "" && a.Reviewer != f.Reviewer) {
			continue
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].AssignedAt.Before(out[j].AssignedAt) })
	if n := limitOr(f.Limit, 5000); len(out) > n {
		out = out[:n]
	}
	return out, nil
}

func (m *Memory) ExtendReviewAssignment(_ context.Context, tenant string, id int64, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.assignment(tenant, id); a != nil && a.Verdict == "" {
		a.ExpiresAt = expires
	}
	return nil
}

func (m *Memory) CastReviewVerdict(_ context.Context, tenant string, id int64, verdict string, weight float64, outcome string, at time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.assignment(tenant, id)
	if a == nil || a.Verdict != "" {
		return false, nil
	}
	a.Verdict, a.Weight, a.Outcome, a.VotedAt = verdict, weight, outcome, at
	return true, nil
}

func (m *Memory) SetReviewOutcome(_ context.Context, tenant string, id int64, outcome string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.assignment(tenant, id); a != nil && a.Verdict != "" {
		a.Outcome = outcome
	}
	return nil
}

func (m *Memory) AddReviewBadge(_ context.Context, tenant, reviewer, badge string, at time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.rev()
	for _, b := range t.badges {
		if b.tenant == tenant && b.Reviewer == reviewer && b.Badge == badge {
			return false, nil
		}
	}
	t.badges = append(t.badges, memBadge{tenant, ReviewBadge{Reviewer: reviewer, Badge: badge, EarnedAt: at}})
	return true, nil
}

func (m *Memory) ListReviewBadges(_ context.Context, tenant, reviewer string, onlyNew bool, limit int) ([]ReviewBadge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ReviewBadge
	for _, b := range m.rev().badges {
		if b.tenant != tenant || (reviewer != "" && b.Reviewer != reviewer) || (onlyNew && !b.DeliveredAt.IsZero()) {
			continue
		}
		out = append(out, b.ReviewBadge)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].EarnedAt.Before(out[j].EarnedAt) })
	if n := limitOr(limit, 500); len(out) > n {
		out = out[:n]
	}
	return out, nil
}

func (m *Memory) AckReviewBadges(_ context.Context, tenant, reviewer string, badges []string, at time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, n := m.rev(), 0
	for i := range t.badges {
		b := &t.badges[i]
		if b.tenant != tenant || b.Reviewer != reviewer || !b.DeliveredAt.IsZero() {
			continue
		}
		for _, want := range badges {
			if b.Badge == want {
				b.DeliveredAt = at
				n++
			}
		}
	}
	return n, nil
}
