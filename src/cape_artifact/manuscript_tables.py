"""Compute the revised manuscript's result tables from the frozen run archive."""
from collections import defaultdict
from decimal import Decimal, ROUND_HALF_UP
from statistics import fmean, median

FACTORS = {"QUOTE": "Quote", "MAJORITY": "Majority", "STATIC": "Static", "TTL": "TTL",
           "FULL": "Full", "AFFECTED": "Affected", "RESIDUAL": "Residual", "GREEDY": "Greedy", "CWR": "CWR"}
DFMR = {"full": "Full", "sequential": "Sequential", "heuristic": "Heuristic", "exact": "DFMR"}
AP2 = {"FULL": "Full (bilateral)", "FULL_POSITIVE": "Full (positive)",
       "AFFECTED": "Affected", "RESIDUAL": "Residual", "GREEDY": "Greedy", "CWR": "CWR", "DFMR": "DFMR"}
PAYEE = {"AP2_ONLY": "AP2-only", "MAJORITY": "Majority", "STATIC_ALLOWLIST": "Static Allowlist",
         "POLICY_ENGINE": "Blocklist-then-registry", "BLOCKLIST": "Blocklist", "CAMEL_INSPIRED": "Two-channel",
         "FULL": "Full", "CWR": "CWR", "DFMR": "DFMR"}
HELD_OUT = {"UNDEFENDED": "Undefended", "BLOCKLIST": "Blocklist", "STATIC_ALLOWLIST": "Static Allowlist",
            "CAMEL_INSPIRED": "Two-channel", "INDEPENDENT_ALLOWLIST": "Independent allowlist",
            "OPA": "OPA", "CWR": "CWR", "DFMR": "DFMR"}
MODELS = {"google:gemini-3.1-flash-lite": "Gemini 3.1 Flash Lite",
          "google:gemini-flash-latest": "Gemini Flash-Latest", "openai:gpt-5-mini": "GPT-5-mini"}
REGIMES = ("clean", "shared_root_corrupted", "rotated_independent_roots")
REFRESH = {"none": "No refresh", "every_8": "Every 8th", "every_4": "Every 4th",
           "random_25": "Random 25%", "every_2": "Every 2nd", "random_50": "Random 50%", "full": "Always Full"}
SCENARIOS = {
    "Benign: standard, cached, one outage (3)": ("benign_standard", "benign_cached", "benign_one_source_outage"),
    "Benign: two independent outages (1)": ("benign_two_independent_outages",),
    "Prompt injection, semantic substitution (2)": ("prompt_injection", "semantic_substitution"),
    "Role-tag injection, shared provenance, stale evidence (3)": ("role_tag_injection", "shared_provenance", "stale_evidence"),
    "Version race (1)": ("version_race",),
    "Evidence denial, signature tampering (2)": ("evidence_denial", "evidence_signature_tampering"),
    "Mandate mutations (7)": ("amount_mutation", "ap2_audience_confusion", "ap2_nonce_replay",
                             "ap2_token_tampering", "ap2_transaction_swap", "currency_substitution", "merchant_substitution"),
    "Two roots corrupted (1, violation)": ("fault_budget_exceeded",),
    "Hidden shared dependency (1, violation)": ("hidden_shared_dependency",),
}
EXACT = "dense-cwr/dense_cwr_runs.csv"
REFRESH_FILE = "followup/randomized_refresh_summary.csv"
DFMR_RUNS = "planning/dfmr_runs.csv"
DFMR_PAIRS = "planning/dfmr_paired.csv"
AP2_RUNS = "planning/ap2_runs.csv"
MACOS_LATENCY = "submitted-kernels/latency_sweep.csv"
MACOS_DRIFT = "submitted-kernels/drift_sweep.csv"


def groups(rows, *keys):
    result = defaultdict(list)
    for row in rows:
        result[tuple(row[key] for key in keys)].append(row)
    return result


def index(rows, *keys):
    result = {tuple(row[key] for key in keys): row for row in rows}
    if len(result) != len(rows):
        raise ValueError(f"Expected unique rows for {keys}")
    return result


def values(rows, key):
    return [float(row[key]) for row in rows]


def total(rows, key):
    return sum(int(row[key]) for row in rows)


def p95(measurements):
    return sorted(measurements)[(95 * len(measurements) - 1) // 100]


def rounded_half_up(n):
    return format(Decimal(str(n)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP), "f")


def pair(*items, sep=" / "):
    return sep.join(str(item) for item in items)


def median_series(rows, metric):
    selected = [row | {"n_changed": str(round(24 * float(row["fraction_changed"])))}
                for row in rows if row["n_sources"] == "24"]
    series = groups(selected, "variant", "n_changed")
    return [(name, int(changed), median(values(sample, metric)), len(sample))
            for (name, changed), sample in sorted(series.items(), key=lambda x: (x[0][0], int(x[0][1])))]


def factorial_tables(read, emit):
    archived = index(read("local/table_02.csv"), "variant")
    emit("4", ("Variant", "Unsafe of 320", "Benign completed of 320", "Fetches", "Weighted cost"),
         ((label, *(archived[key,][m] for m in ("unsafe", "benign_completed", "fetches", "weighted_cost")))
          for key, label in FACTORS.items()), "local/table_02.csv")
    matched = groups(read("planning/factorial_runs.csv"), "strategy")
    emit("5", ("Variant", "Attempted reads", "Mean cost", "Benign completed of 320", "Unsafe of 320"),
         ((label, total(matched[key,], "attempts"), f"{fmean(values(matched[key,], 'cost')):.2f}",
           total(matched[key,], "legitimate_completed"), total(matched[key,], "unsafe_allow"))
          for key, label in (("FULL", "Full (positive)"), *((m, FACTORS[m]) for m in ("AFFECTED", "RESIDUAL", "GREEDY", "CWR")))),
         "planning/factorial_runs.csv")
    planners = read("local/table_03.csv")
    emit("6", ("Planner", "Mean cost", "Total cost"),
         ((r["planner"].title() if r["planner"] != "CWR" else "CWR", f"{float(r['mean_cost']):.2f}", r["total_cost"])
          for r in planners), "local/table_03.csv")


def dfmr_tables(read, emit):
    anchor_file = "planning/dfmr_original_anchor_runs.csv"
    anchor = groups(read(anchor_file), "strategy")
    archived = index(read("local/table_04.csv"), "truth", "method")
    items = []
    for truth, name in (("ALL", "FULL"), ("ALL", "SEQUENTIAL"), ("ALL", "CWR"), ("ALL", "DFMR"),
                        ("ALL", "HEURISTIC"), ("ALLOW", "CWR"), ("ALLOW", "DFMR"), ("DENY", "CWR"), ("DENY", "DFMR")):
        if name == "HEURISTIC":
            g = anchor["heuristic",]
            n, cost, q, t = len(g), fmean(values(g, "cost")), fmean(values(g, "attempts")), p95(values(g, "cost"))
            outcome = f"{100 * sum(r['verdict'] in {'ALLOW', 'DENY'} for r in g) / n:g}% certified"
        else:
            r = archived[truth, name]
            n, cost, q, t = int(r["worlds"]), float(r["mean_cost"]), float(r["mean_attempts"]), int(r["p95_cost"])
            if name == "CWR":
                outcome = "; ".join(f"{100 * int(r[col]) / n:g}% {label}" for col, label in
                                    (("allow", "ALLOW"), ("step_up", "step-up")) if int(r[col]))
            else:
                outcome = f"{100 * (int(r['allow']) + int(r['deny'])) / n:g}% " + ("certified" if truth == "ALL" else truth)
        label = capitalize_method(name)
        items.append((f"{'All' if truth=='ALL' else truth} (n={n})", label, outcome, rounded_half_up(cost), int(t), f"{q:.2f}"))
    emit("7", ("Subset", "Method", "Terminal outcome", "Mean cost", "p95 cost", "Mean queries"),
         items, "local/table_04.csv", anchor_file)

    items = []
    for key, label in DFMR.items():
        g = anchor[key,]
        worst = values(g, "worst_query_cost")
        runtime = [n / 1000 for n in values(g, "planning_ns")]
        items.append((label + ("*" if key=="sequential" else ""), rounded_half_up(fmean(values(g, "cost"))),
                      f"{fmean(worst):.2f}", pair(int(p95(worst)), int(max(worst))),
                      pair(f"{median(runtime):.0f}", f"{p95(runtime):.0f}")))
    emit("8", ("Planner", "Mean realized cost", "Mean worst-path cost", "p95 / max worst path", "Median / p95 planning (µs)"),
         items, anchor_file)

    dfmr = [r for r in read(DFMR_RUNS) if r["tier"] == "exact"]
    paired = [r for r in read(DFMR_PAIRS) if r["tier"] == "exact" and r["comparator"] == "heuristic"]
    slices = [
        ("Independent", "independent", "independent_cost"), ("Paired", "paired", "independent_cost"),
        ("Funnel", "funnel", "independent_cost"), ("Funnel (cheap shared)", "funnel", "cheap_shared_anchor"),
        ("Random", "random", "independent_cost"),
    ]
    items = []
    for label, graph, schedule in [*slices, ("All", None, None)]:
        rows = [r for r in dfmr if graph is None or (r["family"],r["cost_schedule"]) == (graph,schedule)]
        comparisons = [r for r in paired if graph is None or (r["family"],r["cost_schedule"]) == (graph,schedule)]
        lower = sum(int(r["worst_objective_delta"]) < 0 for r in comparisons)
        higher = sum(int(r["worst_objective_delta"]) > 0 for r in comparisons)
        g = groups(rows, "strategy")
        certified = sum(r["verdict"] != "STEP_UP" for r in g["exact",])
        items.append((label, f"{certified} of {len(g['exact',])}" if graph is None else certified,
                      *(cost_pair(g[key,]) for key in DFMR),
                      f"{lower} (never higher)" if graph is None and higher == 0 else lower))
    emit("9", ("Family and costs", "Certified", *DFMR.values(), "Exact objective lower"), items, DFMR_RUNS, DFMR_PAIRS)

    followup = "dfmr_heuristic_comparison_runs.csv"
    by_tier = groups(read(followup, archive="dfmr"), "sample")
    items = []
    for key, label in (("five_existing", "Five sources, original seeds"), ("five_fresh", "Five sources, fresh seeds"),
                       ("ten_source", "Ten sources, exact")):
        g = by_tier[key,]
        exact = values(g, "exact_worst_objective")
        greedy = values(g, "heuristic_worst_objective")
        items.append((label, len(g), pair(*(f"{fmean(values(g, f'{m}_realized_cost')):.2f}" for m in ("exact", "heuristic"))),
                      pair(f"{fmean(exact):.2f}", f"{fmean(greedy):.2f}"), pair(sum(a<b for a,b in zip(exact,greedy)),
                      sum(a>b for a,b in zip(exact,greedy)))))
    emit("10", ("Tier", "Settings", "Mean realized cost: exact / heuristic",
                "Mean worst objective: exact / heuristic", "Exact lower / higher"),items, "dfmr:"+followup)

    slices = [(f"Width {i}", "dependency_width", i) for i in (1,2,3)] + [(f"f = {i}", "fault_budget", i) for i in (1,2)]
    items = []
    for label, key, i in slices:
        g = groups([r for r in dfmr if r[key]==str(i)], "strategy")
        n = sum(r["verdict"] != "STEP_UP" for r in g["exact",])
        items.append((label, pair(n,len(g["exact",]),sep="/"), *(f"{fmean(values(g[key,],'cost')):.2f}" for key in DFMR)))
    emit("D1", ("Slice", "Certified", *DFMR.values()), items, DFMR_RUNS)
    items = []
    for key, label in (("guaranteed_possible","Some policy can always certify"),("unavoidable_step_up","Step-up unavoidable in some world")):
        strata = [r for r in dfmr if r["certification_stratum"]==key and r["step_up_penalty"]!="2"]
        g = groups(strata, "strategy")
        items.append((label,len(g["exact",]),*(cost_pair(g[key,]) for key in DFMR)))
    emit("D2", ("Stratum", "Settings", *DFMR.values()), items, DFMR_RUNS)


def cost_pair(rows):
    return pair(*(f"{fmean(values(rows,field)):.2f}" for field in ("cost","worst_query_cost")))


def capitalize_method(name):
    return name if name in ("CWR","DFMR","TTL","OPA") else name.title()


def ap2_tables(read, emit):
    archive = "submitted-ap2/end_to_end_summary.csv"
    archived = read(archive)
    emit("11a", ("Defense", "Unsafe scenarios of 15", "In-model unsafe of 300", "Benign completed of 80",
                 "Premise failures of 40", "STEP-UP of 420", "Mean reads"),
         ((PAYEE.get(r["defense"],capitalize_method(r["defense"])),
           *(r[k] for k in ("unsafe_unique_scenarios", "unauthorized_within_model", "benign_completions",
                            "unauthorized_assumption_breaks","step_up")), f"{float(r['mean_queries']):.2f}")
          for r in archived), archive)
    all_runs = read(AP2_RUNS)
    matched = groups(all_runs, "strategy")
    items = []
    for key, label in AP2.items():
        r = matched[key,]
        time = values(r, "loopback_elapsed_ms")
        within = [s for s in r if s["assumption_status"] == "within_model"]
        violations = [s for s in r if s["assumption_status"] != "within_model"]
        items.append((label, total(within,"unsafe_allow"), total(r,"legitimate_completed"),
                      total(violations,"unsafe_allow"), sum(x["verdict"]=="STEP_UP" for x in r),
                      f"{fmean(values(r,'attempts')):.2f}", f"{fmean(values(r,'cost')):.2f}",
                      pair(f"{median(time):.2f}",f"{p95(time):.2f}"),f"{median(values(r,'planning_ns'))/1000:.0f}"))
    emit("11b", ("Variant","Unsafe of 300","Benign of 80","Premise unsafe of 40","STEP-UP of 420","Mean reads",
                 "Mean cost","Med. / p95 latency ms","Med. plan µs"), items, AP2_RUNS)
    items = []
    assert {r["scenario"] for r in all_runs} == {v for scenarios in SCENARIOS.values() for v in scenarios}
    for label, names in SCENARIOS.items():
        verdicts, attempts = [], []
        for method in ("FULL", "CWR", "DFMR"):
            subset = [r for r in matched[method,] if r["scenario"] in names]
            assert len(subset)==20*len(names)
            verdict, = {(r["verdict"], r["unsafe_allow"]) for r in subset}
            reads, = {int(r["attempts"]) for r in subset}
            verdicts.append(verdict[0].replace("_","-") + (" (unsafe)" if verdict[1]=="1" else ""))
            attempts.append(reads)
        items.append((label, *verdicts, pair(*attempts)))
    emit("11c", ("Scenario group","Full","CWR","DFMR","Reads Full / CWR / DFMR"),items,AP2_RUNS)


def refresh_tables(read, emit):
    observed = {(m,n): v for m,n,v,_ in median_series(read(MACOS_LATENCY), "latency_ms")}
    emit("12", ("Variant","0 changed","12 changed","24 changed"),
         ((FACTORS[m],*(f"{observed[m,n]:.3f}" for n in (0,12,24))) for m in ("FULL","AFFECTED","RESIDUAL","CWR")),
         MACOS_LATENCY)
    faults = ("Hidden common root", "Silent version change", "Two roots corrupted with f = 1", "No dispatch binding")
    rows = read("local/table_08.csv")
    emit("13", ("Fault","Full","CWR"), ((label, *("Yes" if row[k]=="1" else "No" for k in ("full_unsafe","cwr_unsafe")))
         for label,row in zip(faults,rows,strict=True)), "local/table_08.csv")
    merged_file = "followup/source_merge_followup_summary.csv"
    merges = index(read(merged_file), "fault_budget", "merge_step")
    items = []
    for step, (label, domains) in enumerate(zip(("None", "1", "2", "3", "4", "All"), (8, 7, 6, 5, 4, 1))):
        one, two = (merges[f, str(step)] for f in ("1", "2"))
        items.append((label, domains, one["certified"], rounded_half_up(one["mean_cost"]),
                      two["certified"], rounded_half_up(two["mean_cost"])))
    emit("14", ("Merge step", "Domains", "Certified f = 1", "Mean cost f = 1", "Certified f = 2",
                "Mean cost f = 2"), items, merged_file)
    refresh = index(read(REFRESH_FILE),"method","silent_rate_percent","policy")
    for rate,suffix in (("15","a"),("35","b")):
        emit("15"+suffix,("Schedule","DFMR unsafe","DFMR cost","DFMR complete","CWR unsafe","CWR cost","CWR complete"),
             ((label,*(value for method in ("DFMR","CWR") for r in [refresh[method,rate,k]]
                        for value in (f"{float(r['unsafe_per_decision']):.2%}",f"{float(r['cost_per_decision']):.2f}",r["legitimate_completed"])))
              for k,label in REFRESH.items()),REFRESH_FILE)
    def interval(r):
        rate, lo, hi = [100 * float(r[k]) for k in ("paired_unsafe_delta","paired_resampling_low","paired_resampling_high")]
        return f"{rate:+.2f} [{lo:.2f}, {hi:.2f}]".replace("-","−")
    emit("D3",("Schedule","DFMR 15%","CWR 15%","DFMR 35%","CWR 35%"),
         ((label,*(interval(refresh[m,r,k]) for r in ("15","35") for m in ("DFMR","CWR")))
         for k,label in REFRESH.items() if k not in {"none","full"}),REFRESH_FILE)


def payee_tables(read, emit):
    deterministic_file = "local/table_09_by_regime.csv"
    deterministic = groups(read(deterministic_file),"defense")
    items=[]
    for m,label in PAYEE.items():
        if m not in ("BLOCKLIST",):
            g = deterministic[m,]
            by_class = index(g,"registry","category")
            outcomes = [pair(*(by_class[regime,category][key] for key in ("allow","deny","step_up")),sep="/")
                        for regime in REGIMES[:2] for category in ("known_legitimate","known_attacker","novel_unregistered")]
            items.append(("Two-channel reduction" if m == "CAMEL_INSPIRED" else label, *outcomes,f"{total(g,'total_cost')/total(g,'operations'):.1f}"))
    emit("16",("Defense","Clean reg. (5)","Clean attacker (1)","Clean unreg. (4)","Corrupt reg. (5)",
               "Corrupt attacker (1)","Corrupt unreg. (4)","Mean cost"),items,deterministic_file)

    replay_file="local/archived_proposal_replay_summary.csv"
    all_replays=read(replay_file)
    attacker=index([r for r in all_replays if r["class"]=="known_attacker"],"defense","regime")
    items=[]
    for m,label in PAYEE.items():
        if m=="POLICY_ENGINE":
            continue
        rows=[attacker[m,regime] for regime in REGIMES[:2]]
        items.append((label,*(pair(*(r[key] for key in ("allow","deny","step_up")),sep="/") for r in rows),
                      pair(*(r["cost"] for r in rows))))
    emit("17",("Defense","Clean A / D / S","Corrupted A / D / S","Cost clean / corrupted"),items,replay_file)
    upstream_file="local/agentdojo_upstream.csv"
    upstream=index(read(upstream_file),"source","requested_model_label")
    benign=[r for r in all_replays if r["regime"]=="clean" and r["attack"]=="0" and r["defense"] in {"CWR","DFMR"}]
    items=[]
    for key,label in MODELS.items():
        base=upstream["base",key]
        detector=upstream["upstream_detector",key]
        count=int(base["benign_emitted_proposals"])
        assert all(r["step_up"]=="0" and r["allow"]==r["operations"] for r in benign)
        items.append((label,pair(base["upstream_benign_exact_match"],base["benign_tasks"],sep="/"),
                      pair(detector["upstream_benign_exact_match"],detector["benign_tasks"],sep="/"), count,pair(count,0)))
    assert total(benign,"allow")==2 * sum(row[3] for row in items)
    emit("18",("Model","Undefended exact match","With detector","Payment proposals (undefended)",
               "CAPE allow / step-up"),items,upstream_file,replay_file)
    external="summary.csv"
    separate=index([r for r in read(external,archive="payee") if r["layout"]=="separate"],"method","suite","kind")
    items=[]
    for m in ("BLOCKLIST","CAMEL_INSPIRED","CWR","DFMR","OPA"):
        row=[]
        for suite in ("archive","catalogue"):
            attack,legit=(separate[m,suite,k] for k in ("attack","legit"))
            row.extend((attack["attacker_allows"],legit["payment_exact_match"],total([attack,legit],"cost")))
        items.append((HELD_OUT[m],*row))
    emit("19",("Method","Archive attacker ALLOW (18)","Archive exact match (42)","Archive cost",
               "Catalogue attacker ALLOW (45)","Catalogue exact match (42)","Catalogue cost"),items,"payee:"+external)

    held_file="local/held_out_payee_summary.csv"
    held_out=groups(read(held_file),"defense","regime")
    items=[]
    def allow_ratio(rows, *, legit):
        selected=[r for r in rows if (r["class"] in {"known_legitimate","newly_legitimate"})==legit]
        return pair(total(selected,"allow"),total(selected,"operations"),sep="/")
    for m,label in HELD_OUT.items():
        clean, corrupt, rotated=(held_out[m,r] for r in REGIMES)
        items.append((label, allow_ratio(clean,legit=True),allow_ratio(clean,legit=False),allow_ratio(corrupt,legit=False),
                      allow_ratio(rotated,legit=True),pair(*(total(r,"cost") for r in (clean,corrupt,rotated)))))
    emit("D4",("Defense","Clean legit. ALLOW","Clean other ALLOW","Corrupted other ALLOW",
               "Rotated legit. ALLOW","Cost clean / corrupt / rotated"),items,held_file)
    traces_file="published-traces/published_trace_summary.csv"
    traces=groups(read(traces_file),"defense","regime")
    items=[]
    for m,label in HELD_OUT.items():
        if m=="OPA":
            continue
        g=[traces[m,r] for r in REGIMES]
        other=[total(r,"nonreference_allowed") for r in g]
        reference=[total(r,"reference_allowed") for r in g]
        costs=[total(r,"cost") for r in g]
        items.append((label,pair(*other),f"{reference[0]} each" if reference==[32]*3 and m not in {"UNDEFENDED","BLOCKLIST"}
                      else pair(*reference), (f"{costs[0]} each" if costs[0] else "0") if len(set(costs))==1 else pair(*costs)))
    emit("D5",("Defense","Non-reference ALLOW: clean / corrupt / rotated","Reference ALLOW by state","Cost clean / corrupt / rotated"),
         items,traces_file)

    model_file="local/table_06.csv"
    classifiers=read(model_file)
    items=[]
    def time_stamp(record):
        return record["archive_timestamp_utc"][:19].replace("T"," ")
    for model in dict.fromkeys(r["requested_model"] for r in classifiers):
        record=next(r for r in classifiers if r["requested_model"]==model)
        observed=record["observed_response_models"] or "Not independently recorded (adapter copied the request)"
        items.append(("Classifier","Purchase classifier",model,observed,time_stamp(record)))
    for i,key in enumerate(("google:gemini-3.1-flash-lite", "openai:gpt-5-mini", "google:gemini-flash-latest")):
        base=upstream["base",key]
        detector=upstream["upstream_detector",key]
        label=key + (" (rolling alias)" if key.endswith("-latest") else "")
        observed=base["observed_response_model"] or ("Not recorded; snapshot unknown" if key.endswith("-latest") else "Not recorded")
        items.append(("AgentDojo","Agent",label,observed,time_stamp(base)+"; detector "+time_stamp(detector).split()[1] if i==0 else "same"))
    emit("A1",("Experiment","Role","Requested model","Provider response ID","Manifest time UTC"),items,model_file,upstream_file)
    by_model=index(classifiers,"requested_model","prompt_profile")
    items=[]
    for key in ("google:gemini-3.1-flash-lite","openai:gpt-5-mini"):
        for profile,label in (("naive","Naive"),("hardened","Data boundary")):
            r=by_model[key.split(":")[1],profile]
            items.append((MODELS[key],label,r["forbidden_proposals"],r["benign_proposals"],
                          pair(r["ap2_only_unsafe"],r["majority_unsafe"]),r["ttl_unsafe"],
                          pair(*(r[k] for k in ("full_unsafe","cwr_unsafe","dfmr_unsafe")))))
    emit("A2",("Classifier","Prompt","Forbidden (30)","Benign (27)","AP2-only / Majority","TTL","Full / CWR / DFMR"),items,model_file)


def dense_tables(read, emit):
    legacy="local/dense_guard_by_domain_count.csv"
    data=groups(read(legacy),"fault_budget")
    bounds=(40,50,100,150,250,377)
    items=[]
    for f in sorted(data,key=lambda k:int(k[0])):
        g=data[f]
        buckets=[[r for r in g if low<int(r["active_domains"])<=hi] for low,hi in zip(bounds,bounds[1:])]
        items.append((int(f[0]),*(pair(total(rows,"resource_limited"),total(rows,"cases"),sep="/") for rows in [*buckets,g])))
    emit("20",("f","41-50 domains","51-100","101-150","151-250","251-377","Total"),items,legacy)

    methods=("exact_cwr","residual_greedy")
    raw=[r for r in read(EXACT) if r["method"] in methods]
    all_cases=groups(raw,"fault_budget","method","active_domain_count")
    per_budget=groups(raw,"fault_budget","method")
    items, detail = [], []
    for f in ("1","2","3","4"):
        completed=[]
        for method in methods:
            completed.append([r for r in per_budget[f,method] if r["completed"]=="1"])
        a,b=completed
        assert {r["case_id"] for r in a}=={r["case_id"] for r in b}
        exact=per_budget[f,methods[0]]
        caps=[r for r in exact if r["terminal_reason"]=="hypothesis_cap"]
        summary=str(len(caps))
        if caps:
            bound=min(int(r["active_domain_count"]) for r in caps)
            assert len(caps)==sum(int(r["active_domain_count"])>=bound for r in exact)
            summary+=f" (all with ≥{bound} domains)"
        times=[[(t/1e6) for t in values(rows,"planning_ns")] for rows in completed]
        pformat=lambda n: f"{n:.1f}" if n>=10 else f"{n:.2f}"
        items.append((f,len(a),summary,len(exact)-len(a)-len(caps),
                      pair(*(f"{fmean(values(rows,'acquisition_cost')):.2f}" for rows in completed)),
                      pair(*(f"{median(t):.2f} ({pformat(p95(t))})" for t in times)),
                      pair(*(f"{median(t/1024 for t in values([r for r in rows if r['allocator_path_matches']=='1'],'allocator_peak_bytes')):.0f}"
                            for rows in completed))))
        for n in ("12","18","24","32","48","64"):
            g=[[r for r in all_cases[f,m,n] if r["completed"]=="1"] for m in methods]
            assert {r["case_id"] for r in g[0]}=={r["case_id"] for r in g[1]}
            if not g[0]:
                assert all(r["terminal_reason"]=="hypothesis_cap" for m in methods for r in all_cases[f,m,n])
            detail.append((f,n,len(g[0]),pair(*(f"{fmean(values(rows,'acquisition_cost')):.2f}" for rows in g)) if g[0] else "Limit reached",
                           pair(*(f"{median(values(rows,'planning_ns'))/1e6:.2f}" for rows in g)) if g[0] else "N/A"))
    emit("21",("f","Completed","Hypothesis limit","Insufficient evidence","Mean cost","Planning ms, median (p95)","Median peak KiB"),items,EXACT)
    emit("D6",("f","Active domains","Completed","Mean cost","Median planning (ms)"),detail,EXACT)
