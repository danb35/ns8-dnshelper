package dnsops

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/libdns/libdns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/fakedns"
)

type partialAppendProvider struct {
	*fakedns.Fake
	failed bool
}

func (p *partialAppendProvider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if !p.failed && len(records) > 1 {
		p.failed = true
		if _, err := p.Fake.AppendRecords(ctx, zone, records[:1]); err != nil {
			return nil, err
		}
		return nil, errors.New("provider failed after adding one record")
	}
	return p.Fake.AppendRecords(ctx, zone, records)
}

func TestPartialAppendFailureDoesNotClaimZoneUnchanged(t *testing.T) {
	if os.Getenv("DNSHELPER_MIJNHOST_REGRESSION") != "1" {
		t.Skip("partial-write handling needs changes before record-level Mijn Host writes")
	}
	f := fakedns.New(zone)
	f.Seed(txt("mail", "old"))
	p := &partialAppendProvider{Fake: f}
	o := &Ops{Provider: p, Zone: zone}
	_, err := o.SetRecords(context.Background(), []contract.Record{
		rec("mail", "TXT", "new-one"),
		rec("mail", "TXT", "new-two"),
	}, contract.ModeRRset, nil, false)
	if err == nil {
		t.Fatal("partial provider failure was not reported")
	}
	got, readErr := newOps(f).GetRecords(context.Background(), nil)
	if readErr != nil {
		t.Fatal(readErr)
	}
	unchanged := len(got.Records) == 1 && got.Records[0].Name == "mail" && got.Records[0].Data == "old"
	if !unchanged && (strings.Contains(err.Error(), "zone was left unchanged") ||
		!(strings.Contains(err.Error(), "check the zone") || strings.Contains(err.Error(), "partial"))) {
		t.Fatalf("error does not warn of a partial write: %v; records: %+v", err, got.Records)
	}
}
