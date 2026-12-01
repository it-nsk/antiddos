package storage

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestActiveBlockRecordsAreReadableAndExpiredRowsCanBePruned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	now := time.Date(2026, time.October, 9, 10, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("203.0.113.42")
	if err := store.RecordBlock(context.Background(), ip, "homepage", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	rows, err := reader.ActiveBlocks(context.Background(), now.Add(30*time.Second), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].IP != ip || rows[0].RuleID != "homepage" || !rows[0].StartedAt.Equal(now) || !rows[0].ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("active blocks = %+v", rows)
	}
	rows, err = reader.ActiveBlocks(context.Background(), now.Add(time.Minute), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("expired block still visible: %+v", rows)
	}
	if err := store.PruneExpiredBlocks(context.Background(), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestNFTMigrationStateAndCompletionAreTransactional(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "migration.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if state, err := store.NFTMigrationState(ctx); err != nil || state != "" {
		t.Fatalf("initial state=%q err=%v", state, err)
	}
	now := time.Now().UTC()
	if err := store.RecordBlock(ctx, netip.MustParseAddr("192.0.2.10"), "home", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkNFTMigrationPending(ctx); err != nil {
		t.Fatal(err)
	}
	if state, err := store.NFTMigrationState(ctx); err != nil || state != "firewall_pending" {
		t.Fatalf("pending state=%q err=%v", state, err)
	}
	removed, err := store.CompleteNFTMigration(ctx)
	if err != nil || removed != 1 {
		t.Fatalf("removed=%d err=%v", removed, err)
	}
	if state, err := store.NFTMigrationState(ctx); err != nil || state != "complete" {
		t.Fatalf("complete state=%q err=%v", state, err)
	}
	if blocks, err := store.UnexpiredBlocks(ctx, now); err != nil || len(blocks) != 0 {
		t.Fatalf("blocks=%v err=%v", blocks, err)
	}
	if removed, err := store.CompleteNFTMigration(ctx); err != nil || removed != 0 {
		t.Fatalf("idempotent removed=%d err=%v", removed, err)
	}
}

func TestRecordBlockRejectsInvalidLease(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.RecordBlock(context.Background(), netip.Addr{}, "homepage", time.Now(), time.Now().Add(time.Minute)); err == nil {
		t.Fatal("invalid IP was accepted")
	}
}

func TestRecordBlockMarksFirewallImportAsDetected(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.10")
	if _, _, err := store.ReconcileFirewallBlocks(ctx, now, []FirewallBlock{{IP: ip, ExpiresAt: now.Add(time.Minute)}}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlock(ctx, ip, "rate-limit", now, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	blocks, err := store.UnexpiredBlocks(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Origin != "detected" || blocks[0].RuleID != "rate-limit" {
		t.Fatalf("blocks = %+v, want detected record", blocks)
	}
}

func TestBlockHistorySurvivesExpiryAndSeparatesObservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	if err := store.RecordObservedBlock(ctx, netip.MustParseAddr("192.0.2.20"), "observe", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlock(ctx, netip.MustParseAddr("192.0.2.21"), "firewall", now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneExpiredBlocks(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	dashboard, err := reader.Dashboard(ctx, now.Add(-time.Hour), now.Add(time.Hour), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(dashboard.Blocks) != 2 || dashboard.Blocks[0].Action != "block" || dashboard.Blocks[1].Action != "dry_run" || dashboard.Blocks[0].Active || dashboard.Blocks[1].Active {
		t.Fatalf("history = %+v", dashboard.Blocks)
	}
}

func TestDashboardMarksOnlyCurrentLeasesActive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	activeIP := netip.MustParseAddr("192.0.2.31")
	releasedIP := netip.MustParseAddr("192.0.2.32")
	if err := store.RecordBlock(ctx, activeIP, "firewall", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBlock(ctx, releasedIP, "firewall", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteBlock(ctx, releasedIP); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	dashboard, err := reader.Dashboard(ctx, now.Add(-time.Hour), now.Add(time.Hour), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(dashboard.Blocks) != 2 {
		t.Fatalf("blocks = %+v", dashboard.Blocks)
	}
	active := map[string]bool{}
	for _, block := range dashboard.Blocks {
		active[block.IP] = block.Active
	}
	if !active[activeIP.String()] || active[releasedIP.String()] {
		t.Fatalf("active flags = %+v", active)
	}
}
