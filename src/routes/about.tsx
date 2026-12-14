import { createFileRoute } from "@tanstack/react-router";
import { ATTACK_VERSION } from "@/lib/siren/types";
import { RULES } from "@/lib/siren/rules";

export const Route = createFileRoute("/about")({
  head: () => ({
    meta: [
      { title: "About · Sirenlog" },
      {
        name: "description",
        content:
          "What Sirenlog is, how detections and the risk score work, and what it deliberately is not.",
      },
    ],
    links: [{ rel: "canonical", href: "https://sirenlog.zighresume.com/about" }],
  }),
  component: AboutPage,
});

function AboutPage() {
  return (
    <article className="max-w-3xl space-y-4 text-sm">
      <h1 className="text-2xl font-semibold">About Sirenlog</h1>
      <p>
        A SOC analyst reads logs, decides which alerts are real, and writes down what happened.
        Sirenlog is a small version of that job, already loaded with a fictional day at Larkspur
        Outfitters Co. You can practice the queue, the pivot, and the write-up without an account or
        a server.
      </p>
      <p>
        The case is made up. The company is made up. The addresses sit in documentation ranges. The
        goal is to show log parsing, detection thresholds, ATT&CK mapping, and a clear incident
        note.
      </p>
      <h2 className="text-lg font-semibold">How detections work</h2>
      <p>
        Each rule watches one kind of event and a window. A brute-force rule, for example, counts
        failed logins from one address inside ten minutes. Move the slider and the queue
        recalculates. A Tuned badge appears only when the number differs from the default.{" "}
        {RULES.length} detections plus CORR-01 correlation: 24 rules (23 detections + CORR-01
        correlation).
      </p>
      <h2 className="text-lg font-semibold">Risk score</h2>
      <p>
        Start from the severity: Critical 90, High 70, Medium 45, Low 20, Info 5. Add 5 for each
        extra source that shares an IP or user, up to 10. Add 5 if a success was observed. Subtract
        10 if the address is the allowlisted internal scanner. Clamp the result between 0 and 100.
      </p>
      <h2 className="text-lg font-semibold">Query language</h2>
      <p>
        Free text is an AND of words. Use field:value, quotes, wildcards, and numeric comparisons
        such as {"status:>=400"} and {"bytes:>1000000"}. CIDR such as ip:203.0.113.0/24 works, as do
        NOT, a leading minus, and OR with parentheses. Fields: ip, src, dst, user, host, status,
        method, path, ua, port, proto, action, eventid, source, bytes. user:* matches only events
        that have a user. Errors name the position. The last good results stay on screen. A bare
        comparison suggests the field form, for example {"status:>=400"}.
      </p>
      <h2 className="text-lg font-semibold">Formats</h2>
      <p>
        Linux auth in classic syslog, combined web access logs, UFW key=value plus a CSV variant,
        and Windows Security JSON lines for a documented set of event IDs. Sirenlog does not parse
        binary event logs.
      </p>
      <h2 className="text-lg font-semibold">ATT&CK</h2>
      <p>
        Mappings use ATT&CK {ATTACK_VERSION}. They are educational labels, not a claim that a
        technique was fully carried out. Technique pages open on attack.mitre.org.
      </p>
      <h2 className="text-lg font-semibold">Limits</h2>
      <p>
        Geolocation is illustrative because documentation addresses have no real place. Probe
        detection is a heuristic. This is not a production SIEM, and it will not enrich indicators
        from the network.
      </p>
      <h2 className="text-lg font-semibold">Keyboard</h2>
      <ul className="list-disc pl-5">
        <li>/ focuses search</li>
        <li>g then a opens Alerts</li>
        <li>g then l opens Logs</li>
        <li>? opens the shortcut dialog</li>
      </ul>
      <h2 className="text-lg font-semibold">Privacy</h2>
      <p>
        Nothing leaves your browser. There are no cookies, no analytics, and no third-party
        requests. Notes and tuning stay in local storage on this device. If storage is blocked, the
        page keeps working and tells you edits will not be saved after you leave.
      </p>
      <h2 className="text-lg font-semibold">How Sirenlog stays ethical</h2>
      <p>
        Detection examples are inert and illustrative. Sirenlog is for defensive learning and
        analyzing logs you are authorized to analyze. The company is fictional, the addresses are
        documentation ranges, and the probe strings are placeholders. There are no working exploits.
      </p>
    </article>
  );
}
