package tune

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"carthago/backend/internal/oracle/analyst"
	"carthago/backend/internal/store"
)

// DisagreementStore is what Disagreement reads from the gateway's store.
type DisagreementStore interface {
	ListSessionLabels(ctx context.Context, tenant string, f store.OracleFilter) ([]store.SessionLabel, error)
	GetOracleScore(ctx context.Context, tenant, sessionID string) (*store.OracleScore, error)
	GetOracleVerdict(ctx context.Context, tenant, sessionID string) (*store.OracleVerdict, error)
}

// BandCounts records reviewer conclusions for sessions scored in one band.
type BandCounts struct {
	Band      string
	Confirmed int
	Cleared   int
	Unsure    int
}

func (b BandCounts) Total() int { return b.Confirmed + b.Cleared + b.Unsure }

// OpinionCounts records how often one kind of analyst opinion (rule stub vs AI language
// model) agreed or disagreed with reviewers' own labels.
type OpinionCounts struct {
	Kind string // "stub" or "ai"
	// Total is the number of reviewer-labelled sessions (confirmed or cleared) that had an
	// OK opinion of this kind.
	Total int
	// ClearedAccused: the opinion named a cheat type (not none/inconclusive), and the
	// reviewer cleared the session.
	ClearedAccused int
	// ConfirmedMissed: the opinion said none or inconclusive, and the reviewer confirmed a
	// cheat.
	ConfirmedMissed int
	// BothCheat: both the opinion and the reviewer called it cheating (and the reviewer
	// specified a cheat type); TypeAgreed is how many named the same cheat type.
	BothCheat  int
	TypeAgreed int
}

func (o OpinionCounts) Disagreed() int { return o.ClearedAccused + o.ConfirmedMissed }

// DisagreementReport compares reviewers' own labels (excluding automatic ban labels)
// against the behaviour model's score bands and the analyst's opinions.
type DisagreementReport struct {
	ReviewerLabels int
	BanLabels      int
	Confirmed      int
	Cleared        int
	Unsure         int

	Scored       int
	Bands        [3]BandCounts // clear, watch, review
	ClearedInRev int           // score band review, reviewer cleared
	ConfirmedClr int           // score band clear, reviewer confirmed_cheat

	Stub OpinionCounts
	AI   OpinionCounts
}

// Disagreement computes how often a studio's reviewers disagreed with the behaviour
// model's score band and with the analyst's opinions (split between the rule stub and
// language-model AI opinions).
func Disagreement(ctx context.Context, st DisagreementStore, tenant string) (*DisagreementReport, error) {
	labels, err := st.ListSessionLabels(ctx, tenant, store.OracleFilter{Limit: 10000})
	if err != nil {
		return nil, err
	}
	rep := &DisagreementReport{
		Bands: [3]BandCounts{{Band: store.OracleBandClear}, {Band: store.OracleBandWatch}, {Band: store.OracleBandReview}},
		Stub:  OpinionCounts{Kind: "stub"},
		AI:    OpinionCounts{Kind: "ai"},
	}
	bandIdx := map[string]int{store.OracleBandClear: 0, store.OracleBandWatch: 1, store.OracleBandReview: 2}
	for i := range labels {
		l := &labels[i]
		if store.LabelFromBan(l.Source) {
			rep.BanLabels++
			continue
		}
		rep.ReviewerLabels++
		switch l.Label {
		case store.LabelConfirmedCheat:
			rep.Confirmed++
		case store.LabelCleared:
			rep.Cleared++
		case store.LabelUnsure:
			rep.Unsure++
		}

		if sc, err := st.GetOracleScore(ctx, tenant, l.SessionID); err == nil && sc != nil {
			if idx, ok := bandIdx[sc.Band]; ok {
				rep.Scored++
				switch l.Label {
				case store.LabelConfirmedCheat:
					rep.Bands[idx].Confirmed++
					if sc.Band == store.OracleBandClear {
						rep.ConfirmedClr++
					}
				case store.LabelCleared:
					rep.Bands[idx].Cleared++
					if sc.Band == store.OracleBandReview {
						rep.ClearedInRev++
					}
				case store.LabelUnsure:
					rep.Bands[idx].Unsure++
				}
			}
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}

		if l.Label != store.LabelConfirmedCheat && l.Label != store.LabelCleared {
			continue
		}
		vd, err := st.GetOracleVerdict(ctx, tenant, l.SessionID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return nil, err
		}
		if vd == nil || vd.Status != store.OracleVerdictOK {
			continue
		}
		bucket := &rep.AI
		if vd.Provider == "stub" {
			bucket = &rep.Stub
		}
		bucket.Total++
		accused := vd.CheatType != "" && vd.CheatType != analyst.TypeNone && vd.CheatType != analyst.TypeInconclusive
		if l.Label == store.LabelCleared && accused {
			bucket.ClearedAccused++
		}
		if l.Label == store.LabelConfirmedCheat && !accused {
			bucket.ConfirmedMissed++
		}
		if l.Label == store.LabelConfirmedCheat && accused && l.CheatType != "" {
			bucket.BothCheat++
			if vd.CheatType == l.CheatType {
				bucket.TypeAgreed++
			}
		}
	}
	return rep, nil
}

// Write prints the disagreement report in plain text.
func (r *DisagreementReport) Write(w io.Writer) {
	fmt.Fprintf(w, "Reviewer labels: %d (%d confirmed_cheat, %d cleared, %d unsure); automatic ban labels excluded: %d\n\n",
		r.ReviewerLabels, r.Confirmed, r.Cleared, r.Unsure, r.BanLabels)
	fmt.Fprintf(w, "Behaviour model vs reviewer (%d scored):\n", r.Scored)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "Band\tconfirmed_cheat\tcleared\tunsure\ttotal")
	for _, b := range r.Bands {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\n", b.Band, b.Confirmed, b.Cleared, b.Unsure, b.Total())
	}
	tw.Flush() // #nosec G104 -- a table printed for a person
	revDecided := r.Bands[2].Confirmed + r.Bands[2].Cleared
	clrDecided := r.Bands[0].Confirmed + r.Bands[0].Cleared
	fmt.Fprintf(w, "  cleared in review band: %d/%d   confirmed cheat in clear band: %d/%d\n\n",
		r.ClearedInRev, revDecided, r.ConfirmedClr, clrDecided)

	fmt.Fprintln(w, "Analyst opinion vs reviewer (confirmed_cheat and cleared sessions with an OK opinion):")
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "Opinion\tsessions\tdisagreed\tcleared but accused\tconfirmed but missed\ttype agreed")
	for _, o := range []OpinionCounts{r.Stub, r.AI} {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d/%d\n",
			o.Kind, o.Total, o.Disagreed(), o.ClearedAccused, o.ConfirmedMissed, o.TypeAgreed, o.BothCheat)
	}
	tw.Flush() // #nosec G104 -- a table printed for a person
}
