import {
  Archive,
  ArrowLeftRight,
  AppWindow,
  BriefcaseBusiness,
  Clock,
  FileText,
  TriangleAlert,
  Calculator,
  Dices,
  FileBadge,
  FileDiff,
  FileLock2,
  FileSearch,
  FolderLock,
  Globe,
  KeyRound,
  Link,
  MailSearch,
  MonitorCheck,
  Network,
  Power,
  Router,
  QrCode,
  type LucideIcon,
} from "lucide-react";

/* =========================
   Tool Registry
   ========================= */

/* The navigation, home page and shortcuts are all built from this list. */
export interface Tool {
  id: string;
  label: string;
  icon: LucideIcon;
  summary: string;
  /* What leaves the device when the tool runs. */
  privacy: string;
  /* What the tool cannot tell you, shown under About Tenax in Settings. */
  limits: string;
  /* Whether the tool needs the network, or only uses it when asked. Left out for offline tools. */
  network?: "required" | "optional";
  ready: boolean;
}

export interface ToolGroup {
  id: string;
  label: string;
  tools: Tool[];
}

export const TOOL_GROUPS: ToolGroup[] = [
  {
    id: "password",
    label: "Password Security",
    tools: [
      {
        id: "password-check",
        label: "Password Check",
        icon: KeyRound,
        summary: "See how hard your password is to guess and whether it appears in known data breaches.",
        privacy: "Strength is checked on this device. A breach check runs only when you ask, and shares only a small part of your password's digital fingerprint.",
        limits: "Estimates strength from patterns it can detect, and checks breaches against Have I Been Pwned, which may not contain every leaked password.",
        network: "optional",
        ready: true,
      },
      {
        id: "password-generator",
        label: "Password Generator",
        icon: Dices,
        summary: "Make a random password or passphrase.",
        privacy: "Made on this device. Nothing is saved or sent.",
        limits: "A strong password does not help if it is reused, phished or captured by malware. Other apps can read the clipboard while a password is on it.",
        ready: true,
      },
    ],
  },
  {
    id: "phishing",
    label: "Scam & Phishing",
    tools: [
      {
        id: "url-check",
        label: "URL Checker",
        icon: Link,
        summary: "Inspect a link for signs of phishing before opening it.",
        privacy: "Runs entirely on this device. The address is never opened, followed or sent anywhere.",
        limits: "Examines link addresses for suspicious patterns without visiting the website or checking its reputation, so it cannot verify where a link finally leads.",
        ready: true,
      },
      {
        id: "qr-check",
        label: "QR Code Checker",
        icon: QrCode,
        summary: "Read a QR code image and check what it holds before you scan it.",
        privacy: "Runs entirely on this device. The image is read in memory and never saved or sent, and nothing in the code is opened.",
        limits: "Reads what a code contains and checks the address of any link in it for scam signs without visiting it, so it cannot see where a short link finally leads. It cannot tell whether a sticker has been placed over a genuine code, and a code written in an unusual text encoding may not be readable.",
        ready: true,
      },
      {
        id: "message-check",
        label: "Message Checker",
        icon: MailSearch,
        summary: "Check an email or message for scam signs and see where they are.",
        privacy: "Runs entirely on this device. The message is never saved or sent, no link in it is opened and no attachment is opened.",
        limits: "Looks for common scam signs, checks links without visiting them and reads the sender checks recorded in an email's headers without verifying them. Attachments are listed by name and type only. Outlook .msg files cannot be read.",
        ready: true,
      },
      {
        id: "file-check",
        label: "File Checker",
        icon: FileSearch,
        summary: "Check what a file really is and what it could do, without opening it.",
        privacy: "Runs entirely on this device. The file is read, never opened or run, and nothing is saved or sent.",
        limits: "Not an antivirus. It looks for warning signs without running the file, so it cannot say that a file is safe. A signature is checked without going online, so a withdrawn certificate is not noticed. It cannot read every part of every format, and hidden content in a PDF can be missed.",
        ready: true,
      },
    ],
  },
  {
    id: "network",
    label: "Network Tools",
    tools: [
      {
        id: "dns-lookup",
        label: "DNS Lookup",
        icon: Globe,
        summary: "Query DNS records for a domain.",
        privacy: "Sends the domain name, and for a subdomain sometimes the domain above it, to the DNS server this PC already uses, which may pass it on, as it does for any website you visit. Nothing else leaves this PC. It needs network access to be on, but not necessarily an internet connection, since a DNS server on your own network can answer some names.",
        limits: "Displays DNS records returned by your server, which do not establish whether a domain is trustworthy.",
        network: "required",
        ready: true,
      },
      {
        id: "ip-info",
        label: "IP Information",
        icon: Network,
        summary: "See what kind of address an IP address is, and optionally who runs it.",
        privacy: "The address type is worked out on this PC. Reverse DNS sends the address to the DNS server this PC already uses. The owner and location lookup sends the address to ipinfo.io, an outside service, and only after you confirm it.",
        limits: "Identifies IP address types. Ownership and location from the outside service may be approximate, and a reverse DNS name does not prove who owns an address.",
        network: "optional",
        ready: true,
      },
      {
        id: "tls-check",
        label: "TLS Certificate",
        icon: FileBadge,
        summary: "Check a site's certificate and see what is wrong with it, if anything.",
        privacy: "Connects to the site you enter, on port 443, and only makes a secure handshake. It sends no web request and follows no redirects. The server name is looked up through this PC's DNS server, and the site can see this PC's internet address, as any website can. To check the certificate and whether it has been revoked, Windows may contact certificate authorities and their revocation services, which can see this PC's internet address. A request Windows has already started may finish after you cancel or turn network access off, and its result is thrown away.",
        limits: "Describes the certificate and one connection, not every version or cipher suite the server accepts. A revocation answer may be a recent one Windows kept. A trusted certificate does not establish website safety.",
        network: "required",
        ready: true,
      },
      {
        id: "web-check",
        label: "Website Security",
        icon: AppWindow,
        summary: "See which security settings a website sends to browsers.",
        privacy: "Sends ordinary web requests to the site you enter: its home page over http and https, and the https page once more naming a made-up website. Redirects are followed and checked. A specific page is sent only after you confirm it. The site sees this PC's internet address and that Tenax asked. No cookies or sign-in are sent, cookies are not kept and their values are not shown, and nothing the page refers to is loaded. Windows may also contact certificate authorities.",
        limits: "Reads the settings of one page without signing in. It does not test for weaknesses, run scripts or follow links, and settings can differ between pages. A site may answer Tenax differently from a browser. Only public websites on ports 80 and 443 can be checked, and a system proxy is not used.",
        network: "required",
        ready: true,
      },
      {
        id: "subnet-calc",
        label: "Subnet Calculator",
        icon: Calculator,
        summary: "Work out network ranges, split them and plan subnets.",
        privacy: "Runs entirely on this device. It only does arithmetic on what you type, and does not look at your network or save anything.",
        limits: "Works out ranges from what is typed, and cannot tell what a real network uses or contains. The split picture holds up to 64 blocks, and IPv6 is split no further than /64. The planner works with IPv4 only.",
        ready: true,
      },
      {
        id: "my-network",
        label: "My Network",
        icon: Router,
        summary: "See how this PC is connected, which devices it has talked to and whether anything looks altered.",
        privacy: "Reads the connections, remembered devices, Wi-Fi security, proxy settings and hosts file that Windows already holds. Nothing is changed, sent or saved, and addresses are left out of the copied log.",
        limits: "Lists only devices this PC has recently talked to, and cannot see how they are wired. One reading cannot show that you are being attacked or that a network is safe. Newer versions of Windows need location access before they give Wi-Fi details.",
        ready: true,
      },
      {
        id: "connections",
        label: "Connections",
        icon: ArrowLeftRight,
        summary: "See which programs are waiting for connections and what they are connected to now.",
        privacy: "Reads the connection list, running programs, services and signatures that Windows already holds. Nothing is changed, sent or saved, and addresses and file locations are left out of the copied log.",
        limits: "One moment in time, so short connections can be missed. Without admin rights some locations and signatures cannot be read. A valid signature does not make a program trustworthy, and a waiting port may still be blocked by the firewall.",
        ready: true,
      },
    ],
  },
  {
    id: "device",
    label: "Device Security",
    tools: [
      {
        id: "windows-security",
        label: "Windows Security",
        icon: MonitorCheck,
        summary: "Review antivirus, firewall, updates, startup protection, drive encryption, account and remote access settings.",
        privacy: "Reads settings on this device only. Nothing is changed or sent.",
        limits: "Reads a fixed set of Windows settings, such as antivirus, firewall, updates, drive encryption, accounts and screen lock, and no others. Healthy settings do not guarantee device security, and it cannot see whether your router exposes this PC to the internet.",
        ready: true,
      },
      {
        id: "startup-items",
        label: "Startup & Services",
        icon: Power,
        summary: "See what runs by itself on this PC, who signed it and whether others could replace it.",
        privacy: "Reads this PC only. Nothing is changed or sent.",
        limits: "Lists startup entries, automatic services and scheduled tasks only. It is not a malware scan, and signatures are checked offline.",
        ready: true,
      },
      {
        id: "permissions",
        label: "Permissions",
        icon: FolderLock,
        summary: "See who can read or change a folder or file.",
        privacy: "Reads the access list on this device only. Nothing is changed or sent.",
        limits: "Reads one item's own list. Network drives are not read, and what Windows finally allows can also depend on folders above it and on group membership.",
        ready: true,
      },
      {
        id: "integrity-watch",
        label: "Integrity Watch",
        icon: FileDiff,
        summary: "Save fingerprints of a folder, then see what has changed since.",
        privacy: "Files are read on this device only. The list is saved where you choose and nothing is sent.",
        limits: "Holds up to 20,000 files and 4 GB. Links and online-only files are not opened, and it only checks when you ask.",
        ready: true,
      },
      {
        id: "encrypt-files",
        label: "Encrypt Files",
        icon: FileLock2,
        summary: "Lock a copy of a file with a password, or open one.",
        privacy: "Files are read and written on this device only. The password is not saved or sent.",
        limits: "One file at a time, with a password only. The copy uses the age format. The original file is left as it is.",
        ready: true,
      },
    ],
  },
  {
    id: "investigate",
    label: "Investigate",
    tools: [
      {
        id: "cases",
        label: "Cases",
        icon: BriefcaseBusiness,
        summary: "Create and open investigations.",
        privacy: "Cases stay in the folder you choose and are not encrypted. Nothing is sent.",
        limits: "Fingerprints and history show careless or partial changes, but someone who can edit the whole case can rewrite them. This is not certified forensic software.",
        ready: true,
      },
      {
        id: "evidence",
        label: "Evidence",
        icon: Archive,
        summary: "Keep copies of files, Windows logs and emails, and check they have not changed.",
        privacy: "Cases stay in the folder you choose and are not encrypted. Nothing is sent.",
        limits: "Fingerprints and history show careless or partial changes, but someone who can edit the whole case can rewrite them. This is not certified forensic software. A log shows only what Windows recorded, and passwords are hidden by common patterns, so some may still show.",
        ready: true,
      },
      {
        id: "timeline",
        label: "Timeline",
        icon: Clock,
        summary: "See the events of every log in order, and search them.",
        privacy: "Cases stay in the folder you choose and are not encrypted. Nothing is sent.",
        limits: "Shows only what the logs recorded, on the clocks of the PCs that wrote them. Passwords are hidden by common patterns, so some may still show.",
        ready: true,
      },
      {
        id: "alerts",
        label: "Alerts",
        icon: TriangleAlert,
        summary: "See what fixed rules noticed in the logs, and why.",
        privacy: "Cases stay in the folder you choose and are not encrypted. Nothing is sent.",
        limits: "An alert is something to check, not proof of an attack. Finding none does not show nothing happened.",
        ready: true,
      },
      {
        id: "report",
        label: "Report",
        icon: FileText,
        summary: "Write your conclusion and save the case as a report.",
        privacy: "The report is saved in the case folder, is not encrypted and is not sent anywhere.",
        limits: "It can hold personal details from the logs, so read it before sharing. It is not a certified forensic report.",
        ready: true,
      },
    ],
  },
];

export const ALL_TOOLS = TOOL_GROUPS.flatMap((group) => group.tools);
