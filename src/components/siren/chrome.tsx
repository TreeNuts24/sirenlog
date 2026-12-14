import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import { BellRing, Menu, Moon, Sun, X } from "lucide-react";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { formatStamp, verdictLabel } from "@/lib/siren/format";
import { narrativeFor } from "@/lib/siren/report";
import { referenceVerdict } from "@/lib/siren/engine";
import { OFFICIAL_TACTICS, RULE_BY_ID, TECHNIQUE_TACTICS } from "@/lib/siren/rules";
import { ATTACK_VERSION } from "@/lib/siren/types";
import { useSession } from "./state";

const NAV = [
  { to: "/", label: "Overview" },
  { to: "/alerts", label: "Alerts" },
  { to: "/logs", label: "Logs" },
  { to: "/iocs", label: "IOCs" },
  { to: "/timeline", label: "Timeline" },
  { to: "/report", label: "Report" },
] as const;

const MORE = [
  { to: "/detections", label: "Detections" },
  { to: "/import", label: "Import" },
  { to: "/about", label: "About" },
] as const;

const TOUR: Array<{
  title: string;
  body: string;
  target: string;
  to?: "/" | "/alerts" | "/logs" | "/iocs" | "/timeline" | "/report" | "/import";
  search?: Record<string, string>;
}> = [
  {
    title: "What you are looking at",
    body: "This is a fictional day at Larkspur Outfitters. The logs are already loaded. Nothing is uploaded.",
    target: "intro",
    to: "/",
  },
  {
    title: "Open the top alert",
    body: "Start with the highest risk score. Open A-011 and read the plain-language summary.",
    target: "queue",
    to: "/alerts",
    search: { alert: "A-011" },
  },
  {
    title: "Read the evidence",
    body: "The Evidence tab lists the raw lines that caused the alert. They stay text, never HTML.",
    target: "evidence",
    to: "/alerts",
    search: { alert: "A-011" },
  },
  {
    title: "Playbook",
    body: "Each rule names an ATT&CK technique and a short checklist. Mark the steps you checked.",
    target: "playbook",
    to: "/alerts",
    search: { alert: "A-011" },
  },
  {
    title: "Pivot in the logs",
    body: "Search with field:value. This step opens ip:203.0.113.45.",
    target: "logs",
    to: "/logs",
    search: { q: "ip:203.0.113.45" },
  },
  {
    title: "Flag indicators",
    body: "Mark the attacker address. Defang is a display toggle for sharing, not a lookup.",
    target: "iocs",
    to: "/iocs",
  },
  {
    title: "Decide",
    body: "Set a verdict and a note of at least 10 characters. Closing needs a verdict other than Unreviewed.",
    target: "triage",
    to: "/alerts",
    search: { alert: "A-011" },
  },
  {
    title: "Timeline and report",
    body: "The timeline orders the case. Then open the report, check your triage, or try your own logs.",
    target: "report",
    to: "/timeline",
  },
];

export function Shell({ children }: { children: ReactNode }) {
  const session = useSession();
  const navigate = useNavigate();
  const path = useRouterState({ select: (state) => state.location.pathname });
  const [menu, setMenu] = useState(false);
  const [more, setMore] = useState(false);
  const [help, setHelp] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const moreButton = useRef<HTMLButtonElement>(null);
  const menuPanel = useRef<HTMLDivElement>(null);
  const morePanel = useRef<HTMLDivElement>(null);
  const tourRef = useRef(session.persisted.tour);
  const setTourRef = useRef(session.setTour);
  tourRef.current = session.persisted.tour;
  setTourRef.current = session.setTour;

  useEffect(() => {
    document.documentElement.dataset.ready = "1";
  }, []);

  useEffect(() => {
    setMenu((open) => {
      if (open) menuButton.current?.focus();
      return false;
    });
    setMore(false);
  }, [path]);

  useEffect(() => {
    if (!menu) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMenu(false);
        menuButton.current?.focus();
      }
    };
    const onClick = (event: MouseEvent) => {
      const target = event.target as Node;
      if (menuPanel.current?.contains(target) || menuButton.current?.contains(target)) return;
      setMenu(false);
      menuButton.current?.focus();
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClick);
    return () => {
      document.body.style.overflow = previous;
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onClick);
    };
  }, [menu]);

  useEffect(() => {
    if (!more) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMore(false);
        moreButton.current?.focus();
      }
    };
    const onClick = (event: MouseEvent) => {
      const target = event.target as HTMLElement;
      if (morePanel.current?.contains(target) || moreButton.current?.contains(target)) return;
      setMore(false);
      if (!target.closest("a, button, input, select, textarea")) moreButton.current?.focus();
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClick);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onClick);
    };
  }, [more]);

  useEffect(() => {
    let armed = false;
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const typing = Boolean(target?.closest("input, textarea, select, [contenteditable='true']"));
      if (event.altKey && event.key.toLowerCase() === "n") {
        event.preventDefault();
        const current = tourRef.current;
        if (current === null) return;
        setTourRef.current(current + 1 >= TOUR.length ? null : current + 1);
        return;
      }
      if (event.key === "?" && !typing) {
        event.preventDefault();
        setHelp(true);
      }
      if (typing) return;
      if (event.key === "g") {
        armed = true;
        return;
      }
      if (armed && event.key === "a") void navigate({ to: "/alerts" });
      if (armed && event.key === "l") void navigate({ to: "/logs" });
      if (event.key === "/") {
        event.preventDefault();
        document.getElementById("search")?.focus();
      }
      armed = false;
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate]);

  const step = session.persisted.tour;

  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>
      <div id="app-shell">
        <header className="site-header no-print sticky top-0 z-40 flex items-center gap-2 border-b border-border bg-surface px-3">
          <Link
            to="/"
            className="hit inline-flex items-center gap-2 font-semibold"
            aria-label="Sirenlog home"
          >
            <BellRing aria-hidden="true" className="size-5 text-accent" />
            Sirenlog
          </Link>
          <nav className="ml-auto hidden items-center gap-1 min-[1025px]:flex" aria-label="Primary">
            {NAV.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                className="hit inline-flex items-center px-2 text-sm"
                activeOptions={{ exact: item.to === "/" }}
                activeProps={{ className: "hit inline-flex items-center px-2 text-sm underline" }}
              >
                {item.label}
              </Link>
            ))}
            <div className="relative">
              <button
                ref={moreButton}
                className="hit px-2 text-sm"
                aria-expanded={more}
                aria-controls="more-menu"
                onClick={() => setMore((value) => !value)}
              >
                More
              </button>
              {more ? (
                <div
                  id="more-menu"
                  ref={morePanel}
                  className="absolute right-0 z-50 mt-1 min-w-44 border border-border bg-surface p-1 shadow-sm"
                >
                  {MORE.map((item) => (
                    <Link key={item.to} to={item.to} className="hit flex items-center px-2 text-sm">
                      {item.label}
                    </Link>
                  ))}
                </div>
              ) : null}
            </div>
          </nav>
          <div className="ml-auto flex items-center gap-1 min-[1025px]:ml-0">
            <button
              className="hit px-2 text-sm"
              aria-pressed={session.persisted.clock === "local"}
              onClick={() => session.setClock(session.persisted.clock === "utc" ? "local" : "utc")}
            >
              {session.persisted.clock === "local" ? "Local" : "UTC"}
            </button>
            <button
              className="hit px-2 text-sm"
              onClick={() => session.setTour(session.persisted.tour === null ? 0 : null)}
            >
              Guide
            </button>
            <button
              className="hit px-2"
              aria-label={`Theme: ${session.persisted.theme}`}
              onClick={() =>
                session.setTheme(
                  session.persisted.theme === "light"
                    ? "dark"
                    : session.persisted.theme === "dark"
                      ? "system"
                      : "light",
                )
              }
            >
              {session.persisted.theme === "dark" ? (
                <Moon aria-hidden className="size-4" />
              ) : (
                <Sun aria-hidden className="size-4" />
              )}
            </button>
            <button
              ref={menuButton}
              className="hit px-2 min-[1025px]:hidden"
              aria-expanded={menu}
              aria-controls="mobile-menu"
              aria-label={menu ? "Close menu" : "Open menu"}
              onClick={() => setMenu((value) => !value)}
            >
              {menu ? (
                <X aria-hidden className="size-5" />
              ) : (
                <Menu aria-hidden className="size-5" />
              )}
            </button>
          </div>
        </header>
        {menu ? (
          <div
            id="mobile-menu"
            ref={menuPanel}
            className="menu-panel no-print fixed inset-x-0 top-14 z-40 border-b border-border bg-surface px-3 py-2"
          >
            <nav aria-label="Mobile" className="flex flex-col">
              {[...NAV, ...MORE].map((item) => (
                <Link key={item.to} to={item.to} className="hit flex items-center px-2 text-base">
                  {item.label}
                </Link>
              ))}
            </nav>
          </div>
        ) : null}
        <p className="lab-notice no-print border-b border-border bg-bg px-3 py-1 text-xs text-muted">
          Portfolio project · Fictional lab data
        </p>
        {session.notice ? (
          <div
            className="no-print flex items-start justify-between gap-3 border-b border-border bg-surface px-3 py-2 text-sm"
            role="status"
          >
            <p>{session.notice.text}</p>
            <button className="hit px-2" onClick={session.dismissNotice}>
              Dismiss notice
            </button>
          </div>
        ) : null}
        <main
          id="main"
          tabIndex={-1}
          className="mx-auto min-h-[70vh] w-full max-w-6xl px-3 py-3 outline-none"
        >
          {children}
        </main>
        <footer className="no-print border-t border-border px-3 py-4 text-sm">
          <p className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span>Built by Zigh Ghaykub</span>
            <a
              className="hit inline-flex items-center"
              href="https://zighresume.com"
              target="_blank"
              rel="noopener noreferrer"
            >
              Resume
            </a>
            <MailLink />
          </p>
        </footer>
      </div>
      {session.undoLabel ? (
        <div
          className="no-print fixed bottom-4 left-3 z-40 flex items-center gap-2 border border-border bg-surface px-3 py-2 text-sm shadow-sm"
          role="status"
        >
          <span>{session.undoLabel}</span>
          <button className="hit px-2" onClick={session.undo}>
            Undo
          </button>
        </div>
      ) : null}
      {step !== null ? <TourCard index={step} /> : null}
      {help ? <HelpDialog onClose={() => setHelp(false)} /> : null}
      {confirm ? (
        <Confirm
          title="Reset the demo?"
          body="This clears notes, tuning, and imported logs and restores the Larkspur case."
          confirmLabel="Reset demo"
          onCancel={() => setConfirm(false)}
          onConfirm={() => {
            session.resetDemo();
            setConfirm(false);
          }}
        />
      ) : null}
      <div className="no-print px-3 pb-6">
        <button className="hit text-sm underline" onClick={() => setConfirm(true)}>
          Reset demo
        </button>
      </div>
      <PrintReport />
    </>
  );
}

function MailLink() {
  const [href, setHref] = useState<string | null>(null);
  useEffect(() => {
    const user = "zghaykub";
    const host = "gmail.com";
    setHref(`mailto:${user}@${host}`);
  }, []);
  if (!href)
    return (
      <span className="hit inline-flex items-center" data-cfemail-safe="">
        Contact
      </span>
    );
  return (
    <a className="hit inline-flex items-center" href={href} data-cfemail-safe="">
      Contact
    </a>
  );
}

function restoreFocus(node: HTMLElement | null) {
  const target =
    node && node.isConnected && node !== document.body
      ? node
      : (document.getElementById("search") ?? document.getElementById("main"));
  target?.focus();
}

function TourCard({ index }: { index: number }) {
  const session = useSession();
  const navigate = useNavigate();
  const step = TOUR[index] ?? TOUR[0];
  const live = useRef<HTMLDivElement>(null);
  const [collapsed, setCollapsed] = useState(false);
  const [place, setPlace] = useState<{ top: number; left: number; width: number }>({
    top: 480,
    left: 12,
    width: 320,
  });
  useEffect(() => {
    if (!step) return;
    if (step.to) void navigate({ to: step.to, search: step.search ?? {} });
    let timer = 0;
    const openTab = (name: string) => {
      let tries = 0;
      timer = window.setInterval(() => {
        tries += 1;
        const tab = [...document.querySelectorAll("[role='tab']")].find(
          (item) => item.textContent === name,
        );
        if (tab instanceof HTMLElement) {
          tab.click();
          window.clearInterval(timer);
        } else if (tries > 30) window.clearInterval(timer);
      }, 50);
    };
    if (index === 2) openTab("Evidence");
    if (index === 3) openTab("Playbook");
    if (index === 6) openTab("Triage");
    let placeTimer = 0;
    const placeCard = () => {
      const node = document.querySelector(".tour-target");
      if (!(node instanceof HTMLElement)) return;
      const rect = node.getBoundingClientRect();
      const drawerOpen = Boolean(document.querySelector("[role='dialog']"));
      const cardW = Math.min(320, window.innerWidth - 16);
      const cardH = Math.min(
        document.getElementById("tour-card")?.offsetHeight ||
          (window.innerWidth < 1025 ? 140 : 190),
        window.innerWidth < 1025 ? 140 : 240,
      );
      const tablist = document.querySelector("[role='dialog'] [role='tablist']");
      const tabRect = tablist?.getBoundingClientRect();
      const hits = (spot: { top: number; left: number }, box: DOMRect) =>
        spot.left < box.right &&
        spot.left + cardW > box.left &&
        spot.top < box.bottom &&
        spot.top + cardH > box.top;
      const spots = [
        { top: Math.max(8, window.innerHeight - cardH - 8), left: 8 },
        { top: 64, left: 8 },
        { top: 64, left: Math.max(8, window.innerWidth - cardW - 8) },
        {
          top: Math.max(8, window.innerHeight - cardH - 8),
          left: Math.max(8, window.innerWidth - cardW - 8),
        },
      ];
      const free = (spot: { top: number; left: number }) =>
        !hits(spot, rect) && !(tabRect && hits(spot, tabRect));
      const ordered = drawerOpen ? spots : [spots[2]!, spots[0]!, spots[1]!, spots[3]!];
      const spot = ordered.find(free) ?? spots[0]!;
      setPlace({ ...spot, width: cardW });
    };
    let bound: Element | null = null;
    const bindTimer = window.setInterval(() => {
      const next = document.querySelector(`[data-tour="${step.target}"]`);
      if (!(next instanceof HTMLElement) || next === bound) return;
      document.querySelectorAll(".tour-target").forEach((item) => {
        item.classList.remove("tour-target");
        item.removeAttribute("aria-describedby");
      });
      next.classList.add("tour-target");
      next.setAttribute("aria-describedby", "tour-card");
      const drawerOpen = Boolean(document.querySelector("[role='dialog']"));
      next.scrollIntoView({ block: drawerOpen ? "start" : "nearest" });
      bound = next;
      placeCard();
    }, 80);
    placeTimer = window.setTimeout(placeCard, 200);
    if (live.current)
      live.current.textContent = `Step ${index + 1} of ${TOUR.length}. ${step.title}. ${step.body}`;
    const advance = () => session.setTour(index + 1 >= TOUR.length ? null : index + 1);
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") session.setTour(null);
    };
    const onClick = (event: MouseEvent) => {
      if (!event.isTrusted) return;
      const target = event.target as HTMLElement | null;
      if (!target || target.closest("#tour-card")) return;
      const tab = target.closest("[role='tab']")?.textContent ?? "";
      if (index === 2 && tab.includes("Evidence")) advance();
      if (index === 3 && tab.includes("Playbook")) advance();
      if (index === 4 && target.closest("[aria-label='Log results']")) advance();
      if (index === 7 && target.closest(".lane-label, .lane-bar")) advance();
    };
    const onChange = (event: Event) => {
      if (!event.isTrusted) return;
      const target = event.target as HTMLElement | null;
      if (!target || target.closest("#tour-card")) return;
      if (index === 5 && target.closest("select")) advance();
      if (index === 6) {
        const form = document.querySelector("[data-tour='triage']");
        const verdict = form?.querySelector("select")?.value ?? "";
        const note = form?.querySelector("textarea")?.value ?? "";
        if (verdict !== "unreviewed" && note.replace(/\s/g, "").length >= 10) advance();
      }
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("click", onClick);
    document.addEventListener("change", onChange);
    window.addEventListener("resize", placeCard);
    return () => {
      window.clearInterval(timer);
      window.clearInterval(bindTimer);
      window.clearTimeout(placeTimer);
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("click", onClick);
      document.removeEventListener("change", onChange);
      window.removeEventListener("resize", placeCard);
      document.querySelectorAll(".tour-target").forEach((item) => {
        item.classList.remove("tour-target");
        item.removeAttribute("aria-describedby");
      });
    };
  }, [index, step, session, navigate]);
  if (!step) return null;
  const last = index + 1 >= TOUR.length;
  return (
    <aside
      id="tour-card"
      role="complementary"
      aria-label="Guided case"
      className="tour-card no-print fixed z-[70] max-h-[140px] overflow-auto border border-border bg-surface p-3 shadow-sm min-[1025px]:max-h-[220px]"
      style={{ top: place.top, left: place.left, width: place.width }}
    >
      <div ref={live} className="sr-only" aria-live="polite" />
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs text-muted">
          Case file LS-2026-0042 · Step {index + 1} of {TOUR.length}
        </p>
        <button className="hit px-2 text-xs" onClick={() => setCollapsed((value) => !value)}>
          {collapsed ? "Expand guide" : "Collapse guide"}
        </button>
      </div>
      {collapsed ? null : (
        <>
          <h2 className="text-base font-semibold">{step.title}</h2>
          <p className="text-sm">{step.body}</p>
          <div className="mt-2 flex flex-wrap gap-2">
            <button
              className="hit bg-accent px-3 text-sm text-accent-fg"
              onClick={() => session.setTour(last ? null : index + 1)}
            >
              {last ? "Finish" : "Next"}
            </button>
            <button className="hit px-3 text-sm" onClick={() => session.setTour(null)}>
              Skip tour
            </button>
            <p className="text-xs text-muted">Alt+N next</p>
            {last ? (
              <>
                <Link className="hit inline-flex items-center px-2 text-sm" to="/alerts">
                  Check my triage
                </Link>
                <Link className="hit inline-flex items-center px-2 text-sm" to="/import">
                  Try your own logs
                </Link>
              </>
            ) : null}
          </div>
        </>
      )}
    </aside>
  );
}

function HelpDialog({ onClose }: { onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const node = ref.current;
    const focusable = node?.querySelector<HTMLElement>("button");
    focusable?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-fg/40 p-3 min-[1025px]:items-center"
      role="presentation"
    >
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby="help-title"
        className="w-full max-w-md bg-surface p-4"
      >
        <h2 id="help-title" className="text-lg font-semibold">
          Keyboard shortcuts
        </h2>
        <ul className="mt-2 list-disc pl-5 text-sm">
          <li>/ focuses search</li>
          <li>g then a opens Alerts</li>
          <li>g then l opens Logs</li>
          <li>Alt+N advances the guided case</li>
          <li>Escape closes menus, the drawer, and this dialog</li>
        </ul>
        <button className="hit mt-3 px-3" onClick={onClose}>
          Close help
        </button>
      </div>
    </div>
  );
}

export function Confirm({
  title,
  body,
  confirmLabel,
  onConfirm,
  onCancel,
}: {
  title: string;
  body: string;
  confirmLabel: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    setMounted(true);
  }, []);
  useEffect(() => {
    if (!mounted) return;
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    cancelRef.current?.focus();
    const shell = document.getElementById("app-shell");
    shell?.setAttribute("inert", "");
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onCancel();
        return;
      }
      if (event.key !== "Tab" || !ref.current) return;
      const items = [
        ...ref.current.querySelectorAll<HTMLElement>("button, a, input, textarea, select"),
      ];
      const first = items[0];
      const last = items[items.length - 1];
      if (!first || !last) return;
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      shell?.removeAttribute("inert");
      document.body.style.overflow = previous;
      document.removeEventListener("keydown", onKey);
      restoreFocus(trigger);
    };
  }, [mounted, onCancel]);
  const tree = (
    <div className="no-print fixed inset-0 z-50 flex items-end justify-center bg-fg/40 p-3 min-[1025px]:items-center">
      <div
        ref={ref}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="confirm-title"
        aria-describedby="confirm-body"
        className="w-full max-w-md bg-surface p-4"
      >
        <h2 id="confirm-title" className="text-lg font-semibold">
          {title}
        </h2>
        <p id="confirm-body" className="mt-1 text-sm">
          {body}
        </p>
        <div className="mt-3 flex gap-2">
          <button ref={cancelRef} className="hit px-3" onClick={onCancel}>
            Cancel
          </button>
          <button className="hit bg-accent px-3 text-accent-fg" onClick={onConfirm}>
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
  if (mounted && typeof document !== "undefined") return createPortal(tree, document.body);
  return tree;
}

export function Drawer({
  title,
  onClose,
  children,
  tour,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  tour?: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const onCloseRef = useRef(onClose);
  const [mounted, setMounted] = useState(false);
  onCloseRef.current = onClose;
  useEffect(() => {
    setMounted(true);
  }, []);
  useEffect(() => {
    if (!mounted) return;
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    heading.current?.focus();
    const shell = document.getElementById("app-shell");
    shell?.setAttribute("inert", "");
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        onCloseRef.current();
        return;
      }
      if (event.key !== "Tab" || !ref.current) return;
      const items = [
        ...ref.current.querySelectorAll<HTMLElement>(
          "a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex='-1'])",
        ),
        ...document.querySelectorAll<HTMLElement>("#tour-card button, #tour-card a"),
      ].filter((item) => !item.hasAttribute("disabled"));
      const first = items[0];
      const last = items[items.length - 1];
      if (!first || !last) return;
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      shell?.removeAttribute("inert");
      document.body.style.overflow = previous;
      document.removeEventListener("keydown", onKey, true);
      restoreFocus(trigger);
    };
  }, [mounted]);
  const tree = (
    <div className="fixed inset-0 z-50 flex justify-end bg-fg/40">
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby="drawer-title"
        className="flex h-full w-full flex-col overflow-y-auto bg-surface p-4 min-[1025px]:max-w-xl"
      >
        <div className="flex items-start justify-between gap-3">
          <h2
            id="drawer-title"
            ref={heading}
            tabIndex={-1}
            data-tour={tour}
            className="text-lg font-semibold outline-none"
          >
            {title}
          </h2>
          <button className="hit px-3" onClick={onClose}>
            Close
          </button>
        </div>
        <div className="mt-3 min-w-0">{children}</div>
      </div>
    </div>
  );
  if (mounted) return createPortal(tree, document.body);
  return tree;
}

export function Tabs({
  label,
  tabs,
  value,
  onChange,
}: {
  label: string;
  tabs: { id: string; label: string }[];
  value: string;
  onChange: (id: string) => void;
}) {
  const uid = useId();
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const onKey = (event: React.KeyboardEvent, index: number) => {
    const last = tabs.length - 1;
    let next = index;
    if (event.key === "ArrowRight") next = index === last ? 0 : index + 1;
    else if (event.key === "ArrowLeft") next = index === 0 ? last : index - 1;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = last;
    else return;
    event.preventDefault();
    const id = tabs[next]?.id;
    if (!id) return;
    onChange(id);
    refs.current[next]?.focus();
  };
  useEffect(() => {
    const index = tabs.findIndex((tab) => tab.id === value);
    refs.current[index]?.scrollIntoView({ inline: "nearest", block: "nearest" });
  }, [tabs, value]);
  return (
    <>
      <div
        role="tablist"
        aria-label={label}
        className="flex gap-1 overflow-x-auto border-b border-border"
      >
        {tabs.map((tab, index) => {
          const selected = tab.id === value;
          return (
            <button
              key={tab.id}
              ref={(node) => {
                refs.current[index] = node;
              }}
              id={`${uid}-${tab.id}`}
              role="tab"
              type="button"
              aria-selected={selected}
              aria-controls={`${uid}-panel-${tab.id}`}
              tabIndex={selected ? 0 : -1}
              className="hit shrink-0 px-3 text-sm"
              onClick={() => onChange(tab.id)}
              onKeyDown={(event) => onKey(event, index)}
            >
              {tab.label}
            </button>
          );
        })}
      </div>
      {tabs.map((tab) => (
        <div
          key={tab.id}
          id={`${uid}-panel-${tab.id}`}
          role="tabpanel"
          aria-labelledby={`${uid}-${tab.id}`}
          hidden={tab.id !== value}
        />
      ))}
    </>
  );
}

function PrintReport() {
  const session = useSession();
  const mode = session.persisted.printMode;
  const main = session.incidents[0];
  const narrative = main
    ? session.persisted.narratives[main.id] || narrativeFor(main, session.alerts)
    : "No incident selected.";
  const summary =
    session.persisted.summary ||
    `Larkspur Outfitters, 17 November 2026 UTC. ${session.alerts.length} alerts, ${session.incidents.length} incidents. The highest-risk chain is a scripted intrusion plus several decoys.`;
  return (
    <article className="print-only bg-surface px-6 py-6 text-fg" data-mode={mode}>
      <p className="text-sm">FICTIONAL – PORTFOLIO DEMONSTRATION</p>
      <h1 className="text-3xl font-semibold">Sirenlog — Triage Report</h1>
      <p>
        Case LS-2026-0042 · {session.persisted.analyst} · ATT&CK {ATTACK_VERSION}
      </p>
      <h2 className="mt-6 text-xl font-semibold">Executive summary</h2>
      <p>{summary}</p>
      <h2 className="mt-6 text-xl font-semibold">Incident narrative</h2>
      <p>{narrative}</p>
      {mode === "full" ? (
        <>
          <h2 className="keep mt-6 text-xl font-semibold">Alerts</h2>
          <table className="mt-2 w-full text-left text-sm">
            <thead>
              <tr>
                <th>ID</th>
                <th>Rule</th>
                <th>Severity</th>
                <th>Verdict</th>
                <th>Title</th>
              </tr>
            </thead>
            <tbody>
              {session.alerts
                .filter((alert) => {
                  const verdict = session.triageOf(alert.key).verdict;
                  return verdict !== "false_positive" && verdict !== "benign";
                })
                .map((alert) => (
                  <tr key={alert.id} className="keep">
                    <td className="whitespace-nowrap">{alert.id}</td>
                    <td className="whitespace-nowrap">{alert.ruleId}</td>
                    <td className="capitalize">{alert.severity}</td>
                    <td>{verdictLabel(session.triageOf(alert.key).verdict)}</td>
                    <td>{alert.title}</td>
                  </tr>
                ))}
            </tbody>
          </table>
          <h2 className="keep mt-6 text-xl font-semibold">Notes</h2>
          {session.alerts.some((alert) => session.triageOf(alert.key).note.trim()) ? (
            <ul>
              {session.alerts
                .filter((alert) => session.triageOf(alert.key).note.trim())
                .map((alert) => (
                  <li key={alert.id} className="keep">
                    {alert.id}: {session.triageOf(alert.key).note}
                  </li>
                ))}
            </ul>
          ) : (
            <p>None</p>
          )}
          <h2 className="keep mt-6 text-xl font-semibold">True positive evidence</h2>
          {session.alerts.some(
            (alert) => session.triageOf(alert.key).verdict === "true_positive",
          ) ? (
            session.alerts
              .filter((alert) => session.triageOf(alert.key).verdict === "true_positive")
              .map((alert) => (
                <div key={alert.id} className="keep">
                  <p className="font-semibold">{alert.id}</p>
                  {alert.evidenceIds.slice(0, 5).map((id) => (
                    <pre key={id} className="mono text-xs whitespace-pre-wrap">
                      {session.eventById(id)?.raw ?? id}
                    </pre>
                  ))}
                </div>
              ))
          ) : (
            <p>None</p>
          )}
          <h2 className="keep mt-6 text-xl font-semibold">Flagged indicators</h2>
          {Object.entries(session.persisted.flags).filter(([, tag]) => tag && tag !== "unknown")
            .length ? (
            <ul>
              {Object.entries(session.persisted.flags)
                .filter(([, tag]) => tag && tag !== "unknown")
                .map(([key, tag]) => (
                  <li key={key}>
                    {key.split("|").slice(1).join("|")} {tag}
                  </li>
                ))}
            </ul>
          ) : (
            <p>None</p>
          )}
          <h2 className="keep mt-6 text-xl font-semibold">Timeline</h2>
          {session.alerts.length ? (
            <ul>
              {session.alerts.map((alert) => (
                <li key={alert.id} className="keep">
                  {formatStamp(alert.firstSeen)} {alert.id} {alert.title}
                </li>
              ))}
            </ul>
          ) : (
            <p>None</p>
          )}
          <h2 className="keep mt-6 text-xl font-semibold">ATT&CK</h2>
          <table className="mt-2 w-full text-left text-sm">
            <thead>
              <tr>
                <th>Tactic</th>
                <th>Technique</th>
              </tr>
            </thead>
            <tbody>
              {OFFICIAL_TACTICS.map((tactic) => {
                const techniques = [
                  ...new Set(
                    session.alerts.flatMap(
                      (alert) =>
                        RULE_BY_ID.get(alert.ruleId)
                          ?.attack.filter((item) =>
                            (TECHNIQUE_TACTICS[item.id] ?? []).includes(tactic),
                          )
                          .map((item) => `${item.id} ${item.name}`) ?? [],
                    ),
                  ),
                ];
                if (!techniques.length) return null;
                return (
                  <tr key={tactic} className="keep">
                    <td>{tactic}</td>
                    <td>{techniques.join(", ")}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <h2 className="keep mt-6 text-xl font-semibold">Recommendations</h2>
          <p>Contain the host, reset passwords that succeeded, and block the external addresses.</p>
          <h2 className="keep mt-6 text-xl font-semibold">Appendix</h2>
          {session.alerts.some((alert) => {
            const verdict = session.triageOf(alert.key).verdict;
            return verdict === "false_positive" || verdict === "benign";
          }) ? (
            <ul>
              {session.alerts
                .filter((alert) => {
                  const verdict = session.triageOf(alert.key).verdict;
                  return verdict === "false_positive" || verdict === "benign";
                })
                .map((alert) => (
                  <li key={alert.id}>
                    {alert.id} {alert.ruleId} {verdictLabel(session.triageOf(alert.key).verdict)}{" "}
                    {alert.title}
                  </li>
                ))}
            </ul>
          ) : (
            <p>None</p>
          )}
          {session.persisted.reveal ? (
            <>
              <h2 className="text-xl font-semibold">Reference scorecard</h2>
              <ul>
                {session.alerts
                  .filter((alert) => !alert.manual && !alert.imported)
                  .map((alert) => (
                    <li key={alert.id}>
                      {alert.id}: yours {verdictLabel(session.triageOf(alert.key).verdict)};
                      reference{" "}
                      {verdictLabel(referenceVerdict(alert.ruleId, alert.primary).verdict)}
                    </li>
                  ))}
              </ul>
            </>
          ) : null}
        </>
      ) : null}
      <p className="print-foot">
        Sirenlog — fictional portfolio demonstration · sirenlog.zighresume.com
      </p>
    </article>
  );
}
