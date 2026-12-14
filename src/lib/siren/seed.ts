import { detectAlerts, buildIncidents } from "./engine.ts";
import { parseAuth, parseFirewall, parseWeb, parseWindows } from "./parse.ts";
import type { Alert, Incident, NormalizedEvent } from "./types.ts";

function pad(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

function hms(totalSeconds: number): string {
  const hh = Math.floor(totalSeconds / 3600);
  const mm = Math.floor((totalSeconds % 3600) / 60);
  const ss = totalSeconds % 60;
  return `${pad(hh)}:${pad(mm)}:${pad(ss)}`;
}

function authLine(day: string, seconds: number, host: string, message: string): string {
  return `Nov ${day} ${hms(seconds)} ${host} ${message}`;
}

function webLine(
  day: string,
  seconds: number,
  ip: string,
  user: string,
  method: string,
  path: string,
  status: number,
  bytes: number,
  ua: string,
): string {
  return `${ip} - ${user} [${day}/Nov/2026:${hms(seconds)} +0000] "${method} ${path} HTTP/1.1" ${status} ${bytes} "-" "${ua}"`;
}

function fwLine(
  day: string,
  seconds: number,
  host: string,
  action: "ALLOW" | "BLOCK" | "DENY",
  src: string,
  dst: string,
  dport: number,
  bytesOut: number,
  sport = 40000,
  user?: string,
): string {
  const who = user ? ` USER=${user}` : "";
  return `Nov ${day} ${hms(seconds)} ${host} kernel: [UFW ${action}] IN=eth0 OUT= SRC=${src} DST=${dst} LEN=60 PROTO=TCP SPT=${sport} DPT=${dport} BYTES_OUT=${bytesOut} BYTES_IN=40${who}`;
}

function winLine(iso: string, eventId: number, data: Record<string, string>): string {
  return JSON.stringify({
    TimeCreated: iso,
    EventID: eventId,
    Computer: "dc-01.larkspur.example",
    Channel: "Security",
    EventData: data,
  });
}

function iso(day: string, seconds: number): string {
  return `2026-11-${day}T${hms(seconds)}.000Z`;
}

function mulberry(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PRODUCTS = [
  "/products/cedar-tent",
  "/products/river-kayak",
  "/products/wool-blanket",
  "/cart",
  "/products/camp-stove",
  "/products/lantern",
  "/help/shipping",
  "/products/paddle",
];
const SHOPPER_UA = "Mozilla/5.0 (illustrative) LarkspurShop/2.4";
const SENSITIVE_PATHS = [
  "/backup/example-archive.zip",
  "/config/example-env.txt",
  "/vcs/example-git/HEAD",
  "/admin-panel",
  "/secret/example-secret.txt",
  "/backup/example-config.bak",
  "/admin-panel/users",
  "/files/example-archive.tar",
  "/old/example-env.bak",
  "/debug/example-git/config",
  "/staging/example-secret.json",
  "/export/example-config.sql",
];

export type SeedBundle = {
  authText: string;
  webText: string;
  firewallText: string;
  windowsText: string;
  events: NormalizedEvent[];
  alerts: Alert[];
  incidents: Incident[];
};

let cached: SeedBundle | null = null;

export function buildSeed(): SeedBundle {
  if (cached) return cached;
  const rand = mulberry(20261117);
  const auth: string[] = [];
  const web: string[] = [];
  const fw: string[] = [];
  const win: string[] = [];

  const people = ["ops-admin", "finance-01", "analyst-a", "dev-b", "dev-c", "deploy"];
  for (let i = 0; i < 40; i += 1) {
    const user = people[i % people.length] ?? "analyst-a";
    const ip =
      user === "finance-01"
        ? "10.20.3.21"
        : user === "deploy"
          ? "10.20.2.15"
          : user === "ops-admin"
            ? "192.0.2.50"
            : "10.20.4.8";
    const second = 8 * 3600 + i * 600;
    auth.push(
      authLine(
        "16",
        second,
        "bastion-01",
        `sshd[${1000 + i}]: Accepted password for ${user} from ${ip} port ${41000 + i} ssh2`,
      ),
    );
  }

  const guesses = [
    "root",
    "admin",
    "test",
    "oracle",
    "guest",
    "postgres",
    "user",
    "ubuntu",
    "svc-backup",
    "ops-admin",
  ];
  for (let i = 0; i < 210; i += 1) {
    const second = 3 * 3600 + 10 * 60 + i * 8;
    const name = guesses[i % guesses.length] ?? "root";
    const invalid = name !== "svc-backup" && name !== "ops-admin";
    const phrase = invalid ? `invalid user ${name}` : name;
    auth.push(
      authLine(
        "17",
        second,
        "bastion-01",
        `sshd[${3000 + i}]: Failed password for ${phrase} from 203.0.113.45 port ${42000 + (i % 200)} ssh2`,
      ),
    );
  }
  auth.push(
    authLine(
      "17",
      3 * 3600 + 52 * 60,
      "bastion-01",
      "sshd[3400]: Accepted password for svc-backup from 203.0.113.45 port 44111 ssh2",
    ),
  );
  auth.push(
    authLine(
      "17",
      3 * 3600 + 58 * 60,
      "bastion-01",
      "sudo: svc-backup : TTY=pts/0 ; PWD=/home/svc-backup ; USER=root ; COMMAND=/usr/sbin/useradd support-tmp",
    ),
  );
  auth.push(
    authLine(
      "17",
      3 * 3600 + 59 * 60,
      "bastion-01",
      "useradd[3402]: new user: name=support-tmp, UID=1009, GID=1009, home=/home/support-tmp, shell=/bin/bash",
    ),
  );
  auth.push(
    authLine(
      "17",
      4 * 3600 + 2 * 60,
      "bastion-01",
      "usermod[3403]: add 'support-tmp' to group 'sudo'",
    ),
  );
  auth.push(
    authLine(
      "17",
      4 * 3600 + 5 * 60,
      "bastion-01",
      "sudo: svc-backup : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/cat /var/log/example-target.txt",
    ),
  );

  for (let i = 0; i < 6; i += 1) {
    auth.push(
      authLine(
        "17",
        11 * 3600 + 2 * 60 + i * 15,
        "bastion-01",
        `sshd[${3500 + i}]: Failed password for deploy from 10.20.2.15 port ${45000 + i} ssh2`,
      ),
    );
  }
  auth.push(
    authLine(
      "17",
      11 * 3600 + 4 * 60,
      "bastion-01",
      "sshd[3510]: Accepted password for deploy from 10.20.2.15 port 45010 ssh2",
    ),
  );
  auth.push(
    authLine(
      "17",
      2 * 3600 + 40 * 60,
      "bastion-01",
      "sshd[3600]: Accepted password for finance-01 from 10.20.3.21 port 46001 ssh2",
    ),
  );
  auth.push(
    authLine(
      "17",
      9 * 3600,
      "bastion-01",
      "sshd[3700]: Accepted password for ops-admin from 192.0.2.50 port 47001 ssh2",
    ),
  );
  auth.push(
    authLine(
      "17",
      9 * 3600 + 25 * 60,
      "bastion-01",
      "sshd[3701]: Accepted password for ops-admin from 198.51.100.200 port 47002 ssh2",
    ),
  );

  for (let i = 0; i < 180; i += 1) {
    const user = people[i % people.length] ?? "dev-b";
    const ip =
      user === "ops-admin" ? "192.0.2.50" : user === "finance-01" ? "10.20.3.21" : "10.20.4.8";
    const second = 7 * 3600 + 5 * 60 + i * 180;
    if (second >= 19 * 3600) continue;
    if (user === "ops-admin" && second > 9 * 3600 && second < 9 * 3600 + 25 * 60) continue;
    auth.push(
      authLine(
        "17",
        second,
        "bastion-01",
        `sshd[${5000 + i}]: Accepted password for ${user} from ${ip} port ${48000 + i} ssh2`,
      ),
    );
  }

  const scanStart = 1 * 3600 + 12 * 60;
  for (let i = 0; i < 120; i += 1) {
    const path = i < 12 ? (SENSITIVE_PATHS[i] ?? "/admin-panel") : `/guessed/item-${i}`;
    const status = i < 12 ? 404 : 404;
    web.push(
      webLine(
        "17",
        scanStart + i * 3,
        "198.51.100.23",
        "-",
        "GET",
        path,
        status,
        180,
        "Nikto (illustrative)",
      ),
    );
  }
  web.push(
    webLine(
      "17",
      scanStart + 20,
      "198.51.100.23",
      "-",
      "GET",
      "/assets/..%2F..%2Fexample-target.txt",
      400,
      90,
      "Nikto (illustrative)",
    ),
  );
  web.push(
    webLine(
      "17",
      scanStart + 24,
      "198.51.100.23",
      "-",
      "GET",
      "/search?q=%27SQLI_PROBE_EXAMPLE",
      403,
      120,
      "sqlmap/1.8 (illustrative)",
    ),
  );
  web.push(
    webLine(
      "17",
      scanStart + 28,
      "198.51.100.23",
      "-",
      "GET",
      "/search?q=%3Cscript%3EXSS_PROBE_EXAMPLE%3C/script%3E",
      404,
      110,
      "Nikto (illustrative)",
    ),
  );

  for (let i = 0; i < 120; i += 1) {
    const status = i % 5 === 0 ? 200 : 404;
    web.push(
      webLine(
        "17",
        6 * 3600 + i * 3,
        "192.0.2.77",
        "-",
        "GET",
        `/retired/catalog-${i % 30}`,
        status,
        200,
        "LarkspurCDN-check/1.0",
      ),
    );
  }
  for (let i = 0; i < 80; i += 1) {
    web.push(
      webLine(
        "17",
        8 * 3600 + i * 30,
        "192.0.2.40",
        "-",
        "GET",
        i % 17 === 0 ? "/status.php" : "/health",
        i % 11 === 0 || i % 17 === 0 ? 404 : 200,
        40,
        "LarkspurMonitor/3.1",
      ),
    );
  }

  const sprayUsers = [
    "ops-admin",
    "finance-01",
    "analyst-a",
    "dev-b",
    "dev-c",
    "deploy",
    "guest",
    "ubuntu",
    "postgres",
    "oracle",
    "test",
    "admin",
    "root",
    "user",
    "build-agent",
    "support",
    "billing",
    "hr-01",
    "warehouse",
    "catalog",
    "photo",
    "returns",
    "vendor",
    "intern",
    "editor",
    "svc-mail",
    "svc-ci",
    "backup",
    "monitor",
    "svc-backup",
  ];
  sprayUsers.forEach((user, index) => {
    const status = user === "svc-backup" ? 200 : 401;
    web.push(
      webLine(
        "17",
        3 * 3600 + 15 * 60 + index * 20,
        "203.0.113.77",
        user,
        "POST",
        "/api/login",
        status,
        status === 200 ? 240 : 80,
        "Sirenlog-case/1.0",
      ),
    );
  });

  const shopperIps = [
    "198.51.100.10",
    "198.51.100.11",
    "198.51.100.12",
    "198.51.100.14",
    "198.51.100.15",
    "203.0.113.10",
    "203.0.113.11",
    "203.0.113.12",
    "203.0.113.14",
    "192.0.2.20",
    "192.0.2.21",
    "192.0.2.22",
    "192.0.2.23",
    "192.0.2.24",
    "192.0.2.30",
  ];
  for (let i = 0; i < 1400; i += 1) {
    const ip = shopperIps[Math.floor(rand() * shopperIps.length)] ?? "198.51.100.10";
    const path = PRODUCTS[Math.floor(rand() * PRODUCTS.length)] ?? "/cart";
    const second = Math.floor(rand() * 18 * 3600) + 3600;
    const status = rand() < 0.94 ? 200 : 404;
    web.push(
      webLine(
        "17",
        second,
        ip,
        "-",
        "GET",
        path,
        status,
        1800 + Math.floor(rand() * 4000),
        SHOPPER_UA,
      ),
    );
  }

  const ports = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 3306,
    3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 11211, 27017, 5000, 6667, 8888,
  ];
  ports.forEach((port, index) => {
    fw.push(
      fwLine(
        "17",
        2 * 3600 + 5 * 60 + index * 4,
        "fw-edge-01",
        "BLOCK",
        "198.51.100.23",
        "192.0.2.10",
        port,
        60,
        41000 + index,
      ),
    );
  });
  fw.push(
    fwLine(
      "17",
      2 * 3600 + 8 * 60,
      "fw-edge-01",
      "ALLOW",
      "198.51.100.23",
      "192.0.2.10",
      443,
      200,
      41099,
    ),
  );

  for (let i = 0; i < 20; i += 1) {
    fw.push(
      fwLine(
        "17",
        15 * 3600 + i * 5,
        "fw-edge-01",
        "BLOCK",
        "10.20.9.9",
        "192.0.2.10",
        20 + i,
        60,
        42000 + i,
      ),
    );
  }

  for (let i = 0; i < 25; i += 1) {
    const large = i < 3;
    const seconds = large ? 4 * 3600 + 30 * 60 + i * 5 * 60 : 4 * 3600 + 40 * 60 + (i - 3) * 60;
    fw.push(
      fwLine(
        "17",
        seconds,
        "bastion-01",
        "ALLOW",
        "10.20.1.15",
        "203.0.113.99",
        8443,
        large ? 40_000_000 : 128,
        43000,
        "svc-backup",
      ),
    );
  }
  for (let i = 0; i < 38; i += 1) {
    fw.push(
      fwLine(
        "17",
        4 * 3600 + 40 * 60 + (22 + i) * 60,
        "bastion-01",
        "ALLOW",
        "10.20.1.15",
        "203.0.113.99",
        8443,
        128,
        43100 + i,
      ),
    );
  }

  const noiseSrc = ["10.20.4.8", "10.20.4.9", "10.20.5.4", "192.0.2.20", "192.0.2.21"];
  const noiseDst = ["192.0.2.10", "192.0.2.11", "10.20.1.15"];
  for (let i = 0; i < 900; i += 1) {
    const src = noiseSrc[i % noiseSrc.length] ?? "10.20.4.8";
    const dst = noiseDst[i % noiseDst.length] ?? "192.0.2.10";
    const second = (i * 97) % 86400;
    fw.push(
      fwLine(
        "17",
        second,
        "fw-edge-01",
        "ALLOW",
        src,
        dst,
        i % 7 === 0 ? 22 : 443,
        500 + (i % 50),
        20000 + (i % 1000),
      ),
    );
  }

  for (let i = 0; i < 120; i += 1) {
    const user = people[i % people.length] ?? "dev-c";
    win.push(
      winLine(iso("17", 8 * 3600 + i * 200), 4624, {
        TargetUserName: user,
        IpAddress: "10.20.4.8",
        LogonType: "3",
        SubjectUserName: "dc-01$",
      }),
    );
  }
  for (let i = 0; i < 12; i += 1) {
    win.push(
      winLine(iso("17", 4 * 3600 + i * 20), 4625, {
        TargetUserName: i % 2 === 0 ? "ops-admin" : "svc-backup",
        IpAddress: "203.0.113.45",
        LogonType: "10",
        SubjectUserName: "dc-01$",
      }),
    );
  }
  win.push(
    winLine(iso("17", 4 * 3600 + 8 * 60), 4624, {
      TargetUserName: "svc-backup",
      IpAddress: "203.0.113.45",
      LogonType: "10",
      SubjectUserName: "dc-01$",
    }),
  );
  win.push(
    winLine(iso("17", 4 * 3600 + 10 * 60), 4720, {
      TargetUserName: "support-tmp",
      SubjectUserName: "svc-backup",
      IpAddress: "10.20.8.10",
    }),
  );
  win.push(
    winLine(iso("17", 4 * 3600 + 11 * 60), 4732, {
      TargetUserName: "support-tmp",
      SubjectUserName: "svc-backup",
      TargetGroupName: "Administrators",
      IpAddress: "10.20.8.10",
    }),
  );
  win.push(
    winLine(iso("17", 4 * 3600 + 12 * 60), 1102, {
      SubjectUserName: "svc-backup",
      TargetUserName: "svc-backup",
    }),
  );
  win.push(
    winLine(iso("17", 4 * 3600 + 6 * 60), 4740, {
      TargetUserName: "guest",
      IpAddress: "203.0.113.45",
      SubjectUserName: "dc-01$",
    }),
  );

  const authText = auth.join("\n");
  const webText = web.join("\n");
  const firewallText = fw.join("\n");
  const windowsText = win.join("\n");
  const events = [
    ...parseAuth(authText, { year: 2026 }).events,
    ...parseWeb(webText).events,
    ...parseFirewall(firewallText, { year: 2026 }).events,
    ...parseWindows(windowsText).events,
  ];
  const alerts = detectAlerts(events);
  const incidents = buildIncidents(alerts);
  cached = { authText, webText, firewallText, windowsText, events, alerts, incidents };
  return cached;
}

export function resetSeedCache(): void {
  cached = null;
}
