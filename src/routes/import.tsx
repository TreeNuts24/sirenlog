import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { Confirm } from "@/components/siren/chrome";
import { useSession } from "@/components/siren/state";
import { validateImport } from "@/lib/siren/import-schema";
import type { TriageRecord } from "@/lib/siren/triage";
import { plural } from "@/lib/siren/format";
import type { SourceType } from "@/lib/siren/types";

export const Route = createFileRoute("/import")({
  head: () => ({
    meta: [
      { title: "Import · Sirenlog" },
      { name: "description", content: "Paste or upload logs. Parsing stays in this browser." },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/import" }],
  }),
  component: ImportPage,
});

const TINY = `Nov 17 03:12:45 bastion-01 sshd[9]: Failed password for invalid user admin from 203.0.113.45 port 22 ssh2`;

function ImportPage() {
  const session = useSession();
  const [text, setText] = useState("");
  const [format, setFormat] = useState<SourceType | "auto">("auto");
  const [mode, setMode] = useState<"replace" | "add">("replace");
  const [year, setYear] = useState(2026);
  const [zone, setZone] = useState("UTC");
  const [confirm, setConfirm] = useState(false);
  const [jsonPreview, setJsonPreview] = useState("");
  const [jsonErrors, setJsonErrors] = useState<string[]>([]);
  const [jsonTriage, setJsonTriage] = useState<Record<string, TriageRecord> | undefined>();
  const [jsonReady, setJsonReady] = useState(false);
  const readTriage = (body: string) => {
    const result = validateImport(body);
    if (!result.ok) {
      setJsonErrors(result.errors);
      setJsonPreview("");
      setJsonReady(false);
      return;
    }
    setJsonErrors([]);
    setJsonReady(true);
    setJsonTriage(result.preview.bundle.triage);
    setJsonPreview(
      `${plural(result.preview.alerts, "alert")}, ${plural(result.preview.warnings.length, "warning")}`,
    );
  };
  const onFile = async (file: File | undefined) => {
    if (!file) return;
    const body = await file.text();
    setText(body);
    await session.runImport(body, format, mode, file.size, { year, zone });
  };
  return (
    <div>
      <h1 className="text-2xl font-semibold">Import</h1>
      <p className="text-sm">
        Your logs never leave this browser. Do not paste sensitive production logs; use sanitized
        samples. Syslog year defaults to 2026 and times are treated as UTC.
      </p>
      <div className="mt-2 flex flex-wrap gap-2 text-sm">
        <a
          className="hit inline-flex items-center underline"
          href="/samples/auth-sample.log"
          download
        >
          Auth sample
        </a>
        <a
          className="hit inline-flex items-center underline"
          href="/samples/web-sample.log"
          download
        >
          Web sample
        </a>
        <a
          className="hit inline-flex items-center underline"
          href="/samples/firewall-sample.log"
          download
        >
          Firewall sample
        </a>
        <a
          className="hit inline-flex items-center underline"
          href="/samples/windows-sample.jsonl"
          download
        >
          Windows sample
        </a>
        <button className="hit px-2" onClick={() => setText(TINY)}>
          Try a tiny example
        </button>
      </div>
      <label className="mt-3 block text-sm">
        Format
        <select
          className="ml-2 border border-border bg-surface px-2 max-[1024px]:min-h-11"
          value={format}
          onChange={(event) => setFormat(event.target.value as SourceType | "auto")}
        >
          <option value="auto">Auto</option>
          <option value="auth">Linux auth</option>
          <option value="web">Web access</option>
          <option value="firewall">Firewall</option>
          <option value="windows">Windows JSONL</option>
        </select>
      </label>
      <label className="mt-3 block text-sm">
        Year
        <input
          className="ml-2 w-24 border border-border bg-surface px-2"
          aria-label="Year"
          inputMode="numeric"
          value={year}
          onChange={(event) => {
            const next = Number(event.target.value);
            if (Number.isInteger(next) && next >= 1970 && next <= 2100) setYear(next);
          }}
        />
      </label>
      <label className="mt-3 block text-sm">
        Timezone
        <select
          className="ml-2 border border-border bg-surface px-2"
          aria-label="Timezone"
          value={zone}
          onChange={(event) => setZone(event.target.value)}
        >
          <option value="UTC">UTC</option>
          <option value="America/Chicago">America/Chicago</option>
          <option value="America/New_York">America/New_York</option>
          <option value="Europe/London">Europe/London</option>
        </select>
      </label>
      <p className="mt-1 text-xs text-muted">
        Syslog lines without a zone use this year and timezone. Times in the summary are UTC.
      </p>
      <fieldset className="mt-2 text-sm">
        <legend>Treat as</legend>
        <label className="hit mr-3 inline-flex items-center gap-2">
          <input
            type="radio"
            name="mode"
            checked={mode === "replace"}
            onChange={() => setMode("replace")}
          />{" "}
          Replace imported data
        </label>
        <label className="hit inline-flex items-center gap-2">
          <input
            type="radio"
            name="mode"
            checked={mode === "add"}
            onChange={() => setMode("add")}
          />{" "}
          Add to imported data
        </label>
      </fieldset>
      <textarea
        aria-label="Paste logs"
        className="mt-2 h-40 w-full border border-border bg-surface p-2 text-sm"
        value={text}
        onChange={(event) => setText(event.target.value)}
        placeholder="Paste a log"
      />
      <div
        className="mt-2 border border-dashed border-border p-4 text-sm"
        tabIndex={0}
        role="group"
        aria-label="Drop a log file"
        onDragOver={(event) => event.preventDefault()}
        onDrop={(event) => {
          event.preventDefault();
          const file = event.dataTransfer.files[0];
          void onFile(file);
        }}
      >
        Drop a text file here
        <input
          className="ml-2"
          aria-label="Upload a log file"
          type="file"
          accept=".log,.txt,.json,.jsonl,.csv"
          onChange={(event) => void onFile(event.target.files?.[0])}
        />
      </div>
      <div className="mt-2 flex gap-2">
        <button
          className="hit bg-accent px-3 text-sm text-accent-fg"
          onClick={() => {
            if (!text.trim()) {
              session.pushNotice("Nothing to import.");
              return;
            }
            void session.runImport(text, format, mode, text.length, { year, zone });
          }}
        >
          Run import
        </button>
        <button className="hit px-3 text-sm" onClick={session.cancelImport}>
          Cancel
        </button>
        <button className="hit px-3 text-sm" onClick={() => setConfirm(true)}>
          Clear imported data
        </button>
      </div>
      {session.importProgress !== null ? (
        <p role="status">Import progress {session.importProgress}%</p>
      ) : null}
      {session.importSummary ? <p role="status">{session.importSummary}</p> : null}
      <h2 className="mt-6 text-base font-semibold">Import a Sirenlog triage JSON</h2>
      <label className="hit mt-2 inline-flex items-center px-2 text-sm">
        Choose triage file
        <input
          className="sr-only"
          type="file"
          accept="application/json,.json"
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (!file) return;
            void file.text().then(readTriage);
          }}
        />
      </label>
      <textarea
        aria-label="Triage JSON"
        className="mt-2 h-24 w-full border border-border bg-surface p-2 text-sm"
        onChange={(event) => readTriage(event.target.value)}
      />
      {jsonErrors.map((error) => (
        <p key={error} role="alert">
          {error}
        </p>
      ))}
      {jsonPreview ? (
        <div>
          <p role="status">Preview: {jsonPreview}. Nothing is applied until you confirm.</p>
          <button
            className="hit mt-2 px-3"
            disabled={!jsonReady}
            onClick={() => session.applyTriageFile(jsonTriage)}
          >
            Apply triage file
          </button>
        </div>
      ) : null}
      {confirm ? (
        <Confirm
          title="Clear imported data?"
          body="Imported events leave the explorer. The demo case stays."
          confirmLabel="Clear imported data"
          onCancel={() => setConfirm(false)}
          onConfirm={() => {
            session.clearImported();
            setConfirm(false);
          }}
        />
      ) : null}
    </div>
  );
}
