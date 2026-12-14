package registry

import (
	"context"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/mijnhost"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
)

// Mijn Host replaces the entire record list, and its libdns provider silently
// rewrites existing TTLs outside 1..86400 to 3600.
// Its SetRecords can drop retained RRset members; dnshelper uses delete and
// append instead, so that interface is deliberately not exposed.
type mijnHostProvider struct{ provider *mijnhost.Provider }

func (p mijnHostProvider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	return p.provider.GetRecords(ctx, zone)
}

func (p mijnHostProvider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	return p.provider.ListZones(ctx)
}

func (p mijnHostProvider) checkTTLs(ctx context.Context, zone string, records []libdns.Record) error {
	existing, err := p.provider.GetRecords(ctx, zone)
	if err != nil {
		return err
	}
	for _, record := range existing {
		ttl := record.RR().TTL
		if ttl < time.Second || ttl > 86400*time.Second || ttl%time.Second != 0 {
			return &contract.Error{Code: contract.CodeInvalidRequest, Message: "Mijn Host cannot safely preserve an existing record's TTL"}
		}
	}
	for _, record := range records {
		ttl := record.RR().TTL
		if ttl < 0 || ttl > 86400*time.Second || ttl%time.Second != 0 {
			return &contract.Error{Code: contract.CodeInvalidRequest, Message: "Mijn Host accepts TTLs up to 86400 seconds"}
		}
	}
	return nil
}

func (p mijnHostProvider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if err := p.checkTTLs(ctx, zone, records); err != nil {
		return nil, err
	}
	return p.provider.AppendRecords(ctx, zone, records)
}

func (p mijnHostProvider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if err := p.checkTTLs(ctx, zone, records); err != nil {
		return nil, err
	}
	return p.provider.DeleteRecords(ctx, zone, records)
}
