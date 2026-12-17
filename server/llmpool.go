package server

import (
	"context"
	"fmt"
	"log"
	"time"

	"wsartex/agent"
	"wsartex/db"
	"wsartex/llmpool"
	"wsartex/norma/llm"
)

// LLM 轮询(故障转移)的服务端接线。设计见 docs/LLM轮询设计.md：
//   - 全局激活配置这条路径(agent 未绑定、任务未 pin)才轮询;
//   - 绑定/pin 的路径默认独占该配置,失败即失败(可由 llm_pool_bind_fallback 打开兜底);
//   - 链序 = 激活配置 → 其余按 priority DESC,排除 pool_exclude 的;
//   - 熔断状态进程级共享(s.llmHealth),重建 pool 不清空。

// newLLMHealthRegistry builds the process-wide circuit-breaker registry, mirroring
// state into PG so a cooling-off window survives a restart. Writes are async and
// best-effort — the in-memory copy is authoritative.
func newLLMHealthRegistry(pg *db.DB) *llmpool.Registry {
	if pg == nil {
		return llmpool.NewRegistry(nil, nil)
	}
	persist := func(id int64, st llmpool.State) {
		h := db.LLMHealth{ProfileID: id, Fails: st.Fails, Trips: st.Trips, LastError: st.LastError}
		if !st.OpenUntil.IsZero() {
			t := st.OpenUntil
			h.OpenUntil = &t
		}
		go func() {
			if err := pg.SaveLLMHealth(h); err != nil {
				log.Printf("[llmpool] 熔断状态落库失败: %v", err)
			}
		}()
	}
	forget := func(id int64) {
		go func() { _ = pg.ClearLLMHealth(id) }()
	}
	reg := llmpool.NewRegistry(persist, forget)
	// Restore only windows that haven't expired (LoadLLMHealth filters), so a
	// profile that finished cooling while we were down comes back healthy.
	if rows, err := pg.LoadLLMHealth(); err == nil {
		for _, h := range rows {
			st := llmpool.State{Fails: h.Fails, Trips: h.Trips, LastError: h.LastError, LastAt: h.LastAt}
			if h.OpenUntil != nil {
				st.OpenUntil = *h.OpenUntil
			}
			reg.Restore(h.ProfileID, st)
			log.Printf("[llmpool] 恢复熔断状态: 配置 #%d 冷却至 %s", h.ProfileID, st.OpenUntil.Format(time.RFC3339))
		}
	}
	return reg
}

// poolMember builds one chain member from a profile, reusing the per-profile
// provider cache so every agent pointing at the same profile shares one provider
// (hence one rate limiter). Returns nil when the profile can't be built.
func (s *Server) poolMember(p *db.LLMProfile, rank int) *llmpool.Member {
	prov, cfg, ok := s.providerForProfile(p.ID)
	if !ok {
		return nil
	}
	return &llmpool.Member{
		ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format,
		Priority: p.Priority, Active: p.IsDefault, Rank: rank,
		WindowTokens: cfg.CompactionWindow(), Prov: prov,
	}
}

// poolChain reads the failover chain from the DB. headID/headProv/headCfg describe
// the member that must lead the chain — the globally active profile on the normal
// path, or an explicitly bound one when bound-profile fallback is on. The head is
// passed in (rather than resolved through the cache) so applyLLM's already-built
// provider is reused instead of duplicated.
//
// Returns nil when failover is off or the chain has fewer than two usable members
// — callers then use the bare provider, which is byte-for-byte the old behavior.
func (s *Server) poolChain(headID int64, headProv llm.Provider, headCfg agent.Config) *llmpool.Pool {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	// 拒答兜底与轮询(故障转移)相互独立：任一开启都要构建 Pool（Pool 里才有拒答探针）。
	if !s.m.LLMPoolEnabled() && !s.m.RefusalFallbackEnabled() {
		return nil
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		log.Printf("[llmpool] 读取轮询链失败: %v", err)
		return nil
	}
	var head *db.LLMProfile
	for _, p := range profs {
		if p.ID == headID {
			head = p
			break
		}
	}
	if head == nil { // head excluded from the chain (bound + pool_exclude) — still leads
		if p, err := s.m.pg.ProfileByID(headID); err == nil && p != nil {
			head = p
		} else {
			return nil
		}
	}
	members := []*llmpool.Member{{
		ID: head.ID, Name: head.Name, Model: head.Model, Format: head.Format,
		Priority: head.Priority, Active: head.IsDefault, Rank: llmpool.RankActive,
		WindowTokens: headCfg.CompactionWindow(), Prov: headProv,
	}}
	// 只有轮询(故障转移)开启时才把其余配置拼成备选链。只开拒答兜底时链里就只有链头，
	// 兜底成员作为独立的拒答退路附加到 Pool 上（不进正常轮询）。
	if s.m.LLMPoolEnabled() {
		for _, p := range profs {
			if p.ID == headID {
				continue
			}
			// The globally active profile outranks the others when it isn't the head
			// (bound-fallback chains), so it stays the first fallback tried.
			rank := p.Priority
			if p.IsDefault {
				rank = llmpool.RankActive - 1
			}
			if m := s.poolMember(p, rank); m != nil {
				members = append(members, m)
			}
		}
	}
	fb := s.resolveRefusalFallback(headID)
	if len(members) < 2 && fb.Member == nil {
		return nil // nothing to fail over to and no refusal fallback configured
	}
	pool := llmpool.New(members, s.llmHealth)
	if fb.Member != nil {
		pool.SetRefusalFallback(fb, s.refusalFallbackAudit)
	}
	return pool
}

// resolveRefusalFallback builds the 拒答兜底 strategy from settings: the designated
// profile (resolved to a provider-backed Member, kept OUT of the normal chain), the
// trigger timing, and the pin-after-N predicate. Returns a zero value (disabled)
// when the feature is off, unconfigured, or points at the chain head.
func (s *Server) resolveRefusalFallback(headID int64) llmpool.RefusalFallback {
	if s.m == nil || !s.m.RefusalFallbackEnabled() {
		return llmpool.RefusalFallback{}
	}
	fid := s.m.RefusalFallbackProfileID()
	if fid <= 0 || fid == headID {
		return llmpool.RefusalFallback{} // unset, or same as primary — nothing to fall over to
	}
	p, err := s.m.pg.ProfileByID(fid)
	if err != nil || p == nil {
		return llmpool.RefusalFallback{}
	}
	m := s.poolMember(p, 0)
	if m == nil {
		return llmpool.RefusalFallback{}
	}
	fb := llmpool.RefusalFallback{Member: m, AfterNudge: s.m.RefusalFallbackTrigger() == "nudge_first"}
	if n := s.m.RefusalFallbackPinAfter(); n > 0 {
		fb.Pinned = func(ctx context.Context) bool { return s.refusalFBCount(ctx) >= n }
	}
	return fb
}

// refusalFBCount reads this task's running count of primary→fallback refusal
// switches (0 for non-task runs). Keyed by task registry id from the ctx RunInfo.
func (s *Server) refusalFBCount(ctx context.Context) int {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID == 0 {
		return 0
	}
	if v, ok := s.refusalFBCounts.Load(ri.TaskID); ok {
		if n, ok := v.(int); ok {
			return n
		}
	}
	return 0
}

// refusalFallbackAudit fires when a call switches from the primary to the fallback
// member because of a refusal. It bumps the per-task counter (for pin-after-N) and
// writes a "llm_refusal_fallback" activity so the switch shows in the task trajectory.
// Best-effort: non-task runs (chat) only get the counter skipped; the [llmpool] log
// line still records every switch.
func (s *Server) refusalFallbackAudit(ctx context.Context, from, to *llmpool.Member) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID == 0 {
		return // chat / non-task run — nothing to attribute the activity to
	}
	// Bump the running refusal count for this task (CAS loop over the sync.Map).
	for {
		v, loaded := s.refusalFBCounts.LoadOrStore(ri.TaskID, 1)
		if !loaded {
			break // key was absent; stored 1
		}
		cur, _ := v.(int)
		if s.refusalFBCounts.CompareAndSwap(ri.TaskID, cur, cur+1) {
			break
		}
		// contended — another goroutine changed it; retry
	}
	if s.engine == nil {
		return
	}
	t, ok := s.m.Task(i64s(ri.TaskID))
	if !ok || t == nil {
		return
	}
	fromName := "主模型"
	if from != nil {
		fromName = from.Name
	}
	toName := ""
	if to != nil {
		toName = to.Name + "/" + to.Model
	}
	summary := fmt.Sprintf("%s 触发道德/合规拒答，本回合改用兜底配置 %s 继续", fromName, toName)
	var nodeID *int64
	if ri.IntentID > 0 {
		id := ri.IntentID
		nodeID = &id
	}
	s.engine.emitActivity(t, db.Activity{NodeID: nodeID, Worker: "system", Kind: "llm_refusal_fallback", Summary: summary, Detail: summary})
}

// poolForActive wraps the globally-active provider in the failover chain. Returns
// prov unchanged when failover is off or there's nothing to fall back to.
func (s *Server) poolForActive(activeID int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	pool := s.poolChain(activeID, prov, cfg)
	if pool == nil {
		return prov
	}
	names := make([]string, 0, len(pool.Members()))
	for _, m := range pool.Members() {
		names = append(names, m.Name+"/"+m.Model)
	}
	log.Printf("[llmpool] LLM 轮询已启用，链路(%d): %v", len(names), names)
	return pool
}

// poolForBinding wraps a BOUND profile's provider so it falls back to the chain.
// Only active when both the failover master switch and the bound-fallback switch
// are on; otherwise a bound profile stays exclusive (fails hard), which is the
// default and the documented precedence.
func (s *Server) poolForBinding(id int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	if s.m == nil {
		return prov
	}
	// 绑定配置默认独占；仅当轮询 + bind_fallback 都开才回落到整条轮询链。
	if s.m.LLMPoolEnabled() && s.m.LLMPoolBindFallback() {
		if pool := s.poolChain(id, prov, cfg); pool != nil {
			return pool
		}
		return prov
	}
	// 绑定独占路径下，拒答兜底仍适用（它与轮询相互独立）：只把绑定配置当链头，附加兜底
	// 成员作为拒答退路，不引入其它轮询成员，保持“绑定即独占”语义。
	if s.m.RefusalFallbackEnabled() {
		if pool := s.poolBindingRefusalOnly(id, prov, cfg); pool != nil {
			return pool
		}
	}
	return prov
}

// poolBindingRefusalOnly builds a head-only Pool (the bound profile as the sole
// chain member) with the 拒答兜底 member attached. Used so a bound-exclusive agent
// still gets refusal fallback without pulling in the rest of the failover chain.
func (s *Server) poolBindingRefusalOnly(headID int64, headProv llm.Provider, headCfg agent.Config) *llmpool.Pool {
	fb := s.resolveRefusalFallback(headID)
	if fb.Member == nil {
		return nil
	}
	head, err := s.m.pg.ProfileByID(headID)
	if err != nil || head == nil {
		return nil
	}
	members := []*llmpool.Member{{
		ID: head.ID, Name: head.Name, Model: head.Model, Format: head.Format,
		Priority: head.Priority, Active: head.IsDefault, Rank: llmpool.RankActive,
		WindowTokens: headCfg.CompactionWindow(), Prov: headProv,
	}}
	pool := llmpool.New(members, s.llmHealth)
	pool.SetRefusalFallback(fb, s.refusalFallbackAudit)
	return pool
}

// LLMPoolMemberStatus is one chain entry as shown in the UI.
type LLMPoolMemberStatus struct {
	ProfileID string `json:"profile_id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Format    string `json:"format"`
	Priority  int    `json:"priority"`
	Active    bool   `json:"active"`   // is the globally-activated profile
	Excluded  bool   `json:"excluded"` // pool_exclude — not a failover target
	// Health: state is "ok" | "degraded" (failing but not tripped) | "tripped".
	State        string `json:"state"`
	Fails        int    `json:"fails"`
	Trips        int    `json:"trips"`
	CooldownSecs int    `json:"cooldown_secs"` // remaining cooling-off seconds; 0 = none
	LastError    string `json:"last_error,omitempty"`
	LastAt       string `json:"last_at,omitempty"`
}

// llmPoolStatus reports the whole picture for the LLM page: whether failover is
// on, the resolved chain order, and each profile's breaker state. Excluded
// profiles are listed too (flagged), so the user can see why one isn't in line.
func (s *Server) llmPoolStatus() map[string]any {
	out := map[string]any{
		"enabled":                     false,
		"bind_fallback":               false,
		"chain":                       []LLMPoolMemberStatus{},
		"refusal_fallback_enabled":    false,
		"refusal_fallback_profile_id": "0",
		"refusal_fallback_trigger":    "immediate",
		"refusal_fallback_pin_after":  0,
	}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	out["enabled"] = s.m.LLMPoolEnabled()
	out["bind_fallback"] = s.m.LLMPoolBindFallback()
	// 拒答兜底（与轮询相互独立）：开关 + 指定配置 id（字符串，与 chain 的 profile_id 对齐，
	// "0"=未指定）+ 触发时机 + 连续拒答钉死阈值。
	out["refusal_fallback_enabled"] = s.m.RefusalFallbackEnabled()
	out["refusal_fallback_profile_id"] = i64s(s.m.RefusalFallbackProfileID())
	out["refusal_fallback_trigger"] = s.m.RefusalFallbackTrigger()
	out["refusal_fallback_pin_after"] = s.m.RefusalFallbackPinAfter()

	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return out
	}
	health := s.llmHealth.Snapshot()
	now := time.Now()
	// Chain order: active first, then priority DESC / id ASC — the same ordering
	// PoolProfiles applies, recomputed here so excluded ones can be shown in place.
	chain := make([]LLMPoolMemberStatus, 0, len(all))
	for _, p := range all {
		st := health[p.ID]
		m := LLMPoolMemberStatus{
			ProfileID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format,
			Priority: p.Priority, Active: p.IsDefault, Excluded: p.PoolExclude,
			State: "ok", Fails: st.Fails, Trips: st.Trips,
			LastError: st.LastError,
		}
		if st.Open() {
			m.State = "tripped"
			m.CooldownSecs = int(st.OpenUntil.Sub(now).Seconds()) + 1
		} else if st.Fails > 0 {
			m.State = "degraded"
		}
		if !st.LastAt.IsZero() {
			m.LastAt = st.LastAt.Format(time.RFC3339)
		}
		chain = append(chain, m)
	}
	sortPoolStatus(chain)
	out["chain"] = chain
	return out
}

// sortPoolStatus orders the status rows exactly like the live chain: active first,
// then priority DESC, then id ASC (the incoming slice is already id-ordered, so a
// stable insertion sort on the first two keys is enough).
func sortPoolStatus(in []LLMPoolMemberStatus) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && poolLess(in[j], in[j-1]); j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func poolLess(a, b LLMPoolMemberStatus) bool {
	if a.Active != b.Active {
		return a.Active
	}
	return a.Priority > b.Priority
}
