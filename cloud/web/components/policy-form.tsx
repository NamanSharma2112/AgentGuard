"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import type { PolicyResponse, RuleInfo, Severity } from "@/types/api";
import { Button } from "@/components/ui/button";
import { Hint, Label, Select, Textarea } from "@/components/ui/input";
import { Notice } from "@/components/ui/states";
import { SeverityBadge } from "@/components/ui/badge";

export const severities: Severity[] = ["info", "low", "medium", "high", "critical"];

const exampleRules = `version: 1
rules:
  - id: ORG001
    name: Internal hostname in agent instructions
    description: Agent instructions mention an internal-only host.
    severity: medium
    confidence: medium
    pattern: '\\b[a-z0-9-]+\\.corp\\.example\\.com\\b'
    remediation: Remove internal hostnames from files agents read.
`;

interface ValidateResult {
  valid: boolean;
  errors?: string[];
  rules?: { id: string; title: string; severity: Severity; confidence: string }[];
}

function RuleToggles({ rules, disabled, onChange, readOnly }: { rules: RuleInfo[]; disabled: string[]; onChange: (v: string[]) => void; readOnly: boolean }) {
  return (
    <fieldset className="divide-y divide-line rounded-md border border-line" disabled={readOnly}>
      <legend className="sr-only">Built-in rules</legend>
      {rules.map((r) => {
        const on = !disabled.includes(r.id);
        return (
          <label key={r.id} className="flex cursor-pointer items-start gap-3 px-3.5 py-2.5 text-[13px] has-[:disabled]:cursor-default">
            <input type="checkbox" className="mt-0.5 accent-[var(--color-accent)]" checked={on}
              onChange={() => onChange(on ? [...disabled, r.id] : disabled.filter((d) => d !== r.id))} />
            <span className="min-w-0 flex-1">
              <span className="font-mono text-xs text-muted">{r.id}</span> <span className="font-medium text-ink">{r.title}</span>
              <span className="block text-xs text-muted">{r.category}</span>
            </span>
            <SeverityBadge severity={r.severity} />
          </label>
        );
      })}
    </fieldset>
  );
}

/** The organization-wide policy. */
export function OrgPolicyForm({ slug, data, rules, onSaved }: { slug: string; data: PolicyResponse; rules: RuleInfo[]; onSaved: (p: PolicyResponse) => void }) {
  const eff = data.effective;
  const [minSeverity, setMinSeverity] = useState<string>(eff.min_severity);
  const [schedule, setSchedule] = useState<string>(eff.scan_schedule);
  const [dismissRole, setDismissRole] = useState<string>(eff.dismiss_min_role);
  const [disabled, setDisabled] = useState<string[]>(eff.disabled_rules ?? []);
  const [yaml, setYaml] = useState<string>(eff.custom_rules_yaml ?? "");
  const [busy, setBusy] = useState<"save" | "check">();
  const [result, setResult] = useState<{ tone: "ok" | "bad" | "warn"; text: string }>();
  const [check, setCheck] = useState<ValidateResult>();
  const readOnly = !data.can_edit;

  async function validate() {
    setBusy("check");
    try {
      setCheck(await api<ValidateResult>(`/orgs/${slug}/policy/validate`, { method: "POST", body: { custom_rules_yaml: yaml } }));
    } catch (e) {
      setCheck({ valid: false, errors: [e instanceof ApiError ? e.message : "Validation failed."] });
    } finally {
      setBusy(undefined);
    }
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy("save");
    setResult(undefined);
    try {
      const saved = await api<PolicyResponse>(`/orgs/${slug}/policy`, {
        method: "PUT",
        body: { min_severity: minSeverity, scan_schedule: schedule, dismiss_min_role: dismissRole, disabled_rules: disabled, custom_rules_yaml: data.plan_allows.custom_rules ? yaml : "" },
      });
      setResult({ tone: "ok", text: "Policy saved. It applies from the next scan." });
      onSaved(saved);
    } catch (err) {
      setResult({ tone: err instanceof ApiError && err.isPlanLimit ? "warn" : "bad", text: err instanceof ApiError ? err.message : "Saving failed." });
    } finally {
      setBusy(undefined);
    }
  }

  return (
    <form onSubmit={save} className="space-y-6" aria-label="Organization policy">
      <div className="grid gap-5 sm:grid-cols-3">
        <div>
          <Label htmlFor="min-severity">Minimum severity</Label>
          <Select id="min-severity" value={minSeverity} disabled={readOnly} onChange={(e) => setMinSeverity(e.target.value)}>
            {severities.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
          </Select>
          <Hint>Findings below this severity aren&apos;t recorded.</Hint>
        </div>
        <div>
          <Label htmlFor="schedule">Scheduled scans</Label>
          <Select id="schedule" value={schedule} disabled={readOnly} onChange={(e) => setSchedule(e.target.value)}>
            <option value="off">Off</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </Select>
          <Hint>For monitored repositories. Push scans run regardless.</Hint>
        </div>
        <div>
          <Label htmlFor="dismiss-role">Who can dismiss findings</Label>
          <Select id="dismiss-role" value={dismissRole} disabled={readOnly} onChange={(e) => setDismissRole(e.target.value)}>
            <option value="member">Members and above</option>
            <option value="admin">Admins and owners</option>
            <option value="owner">Owners only</option>
          </Select>
          <Hint>Applies to dismissing and accepting risk.</Hint>
        </div>
      </div>

      <div>
        <Label>Built-in rules</Label>
        <RuleToggles rules={rules} disabled={disabled} onChange={setDisabled} readOnly={readOnly} />
      </div>

      <div>
        <div className="flex items-center justify-between">
          <Label htmlFor="custom-rules">Custom rules (YAML)</Label>
          {data.plan_allows.custom_rules && !readOnly && !yaml && (
            <button type="button" className="mb-1.5 text-xs font-medium text-accent hover:underline" onClick={() => setYaml(exampleRules)}>Insert example</button>
          )}
        </div>
        {data.plan_allows.custom_rules ? (
          <>
            <Textarea id="custom-rules" rows={10} spellCheck={false} className="font-mono text-xs" value={yaml} disabled={readOnly}
              onChange={(e) => { setYaml(e.target.value); setCheck(undefined); }} placeholder="version: 1&#10;rules: []" />
            <Hint>Same format as the CLI&apos;s .agentguard.yml rules section. Patterns are RE2 regular expressions; rule IDs can&apos;t reuse built-in IDs.</Hint>
            {!readOnly && <Button type="button" size="sm" variant="secondary" className="mt-2" onClick={() => void validate()} busy={busy === "check"} disabled={!yaml.trim()}>Check rules</Button>}
            {check && (check.valid ? (
              <Notice tone="ok" className="mt-2">Valid: {check.rules?.length ?? 0} rule{check.rules?.length === 1 ? "" : "s"} ({check.rules?.map((r) => r.id).join(", ")}).</Notice>
            ) : (
              <Notice tone="bad" className="mt-2"><ul className="list-inside list-disc">{check.errors?.map((e) => <li key={e}>{e}</li>)}</ul></Notice>
            ))}
          </>
        ) : (
          <Notice>Custom rules are available on the Business plan.</Notice>
        )}
      </div>

      {result && <Notice tone={result.tone}>{result.text}</Notice>}
      {readOnly ? (
        <p className="text-[13px] text-muted">{data.plan_allows.policies ? "Only admins and owners can change the policy." : "Editing policies is available on the Team and Business plans. The defaults shown apply."}</p>
      ) : (
        <Button type="submit" busy={busy === "save"}>Save policy</Button>
      )}
    </form>
  );
}

/** A per-repository override: empty values inherit the organization policy. */
export function RepoPolicyForm({ slug, repoId, data, rules, onSaved }: { slug: string; repoId: string; data: PolicyResponse; rules: RuleInfo[]; onSaved: () => void }) {
  const p = data.policy;
  const [minSeverity, setMinSeverity] = useState(p?.min_severity ?? "");
  const [schedule, setSchedule] = useState(p?.scan_schedule ?? "");
  const [overrideRules, setOverrideRules] = useState(p?.disabled_rules != null);
  const [disabled, setDisabled] = useState<string[]>(p?.disabled_rules ?? data.effective.disabled_rules ?? []);
  const [busy, setBusy] = useState<string>();
  const [msg, setMsg] = useState<{ tone: "ok" | "bad" | "warn"; text: string }>();
  const readOnly = !data.can_edit;
  const base = `/orgs/${slug}/repositories/${repoId}/policy`;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy("save");
    setMsg(undefined);
    try {
      await api(base, { method: "PUT", body: { min_severity: minSeverity || null, scan_schedule: schedule || null, disabled_rules: overrideRules ? disabled : null } });
      setMsg({ tone: "ok", text: "Override saved." });
      onSaved();
    } catch (err) {
      setMsg({ tone: err instanceof ApiError && err.isPlanLimit ? "warn" : "bad", text: err instanceof ApiError ? err.message : "Saving failed." });
    } finally {
      setBusy(undefined);
    }
  }
  async function reset() {
    setBusy("reset");
    try {
      await api(base, { method: "DELETE" });
      setMinSeverity("");
      setSchedule("");
      setOverrideRules(false);
      setMsg({ tone: "ok", text: "This repository now follows the organization policy." });
      onSaved();
    } catch (err) {
      setMsg({ tone: "bad", text: err instanceof ApiError ? err.message : "Reset failed." });
    } finally {
      setBusy(undefined);
    }
  }

  return (
    <form onSubmit={save} className="space-y-4" aria-label="Repository policy override">
      <ul className="list-inside list-disc text-[13px] text-ink-2">
        {data.description.map((d) => <li key={d}>{d}</li>)}
      </ul>
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <Label htmlFor="repo-min-severity">Minimum severity</Label>
          <Select id="repo-min-severity" value={minSeverity} disabled={readOnly} onChange={(e) => setMinSeverity(e.target.value as Severity | "")}>
            <option value="">Inherit from organization</option>
            {severities.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
          </Select>
        </div>
        <div>
          <Label htmlFor="repo-schedule">Scheduled scans</Label>
          <Select id="repo-schedule" value={schedule} disabled={readOnly} onChange={(e) => setSchedule(e.target.value as "off" | "daily" | "weekly" | "")}>
            <option value="">Inherit from organization</option>
            <option value="off">Off</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
          </Select>
        </div>
      </div>
      <label className="flex items-center gap-2 text-[13px]">
        <input type="checkbox" className="accent-[var(--color-accent)]" checked={overrideRules} disabled={readOnly} onChange={(e) => setOverrideRules(e.target.checked)} />
        Choose rules for this repository instead of inheriting
      </label>
      {overrideRules && <RuleToggles rules={rules} disabled={disabled} onChange={setDisabled} readOnly={readOnly} />}
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      {!readOnly && (
        <div className="flex gap-2">
          <Button type="submit" size="sm" busy={busy === "save"}>Save override</Button>
          {p && <Button size="sm" variant="secondary" onClick={() => void reset()} busy={busy === "reset"}>Use organization policy</Button>}
        </div>
      )}
      {readOnly && !data.plan_allows.policies && <p className="text-[13px] text-muted">Repository overrides are available on the Team and Business plans.</p>}
    </form>
  );
}
