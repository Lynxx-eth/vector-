import { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Activity, AlertCircle, AlertTriangle, ArrowRight, ArrowUpRight,
  BadgeCheck, Bell, BookOpen, Building2, Check, CheckCircle2,
  ChevronDown, ChevronLeft, ChevronRight, Clock3, Download,
  ExternalLink, FileCheck2, FileDown, FileSearch, Fingerprint, Globe2,
  FolderGit2, HardDrive, LayoutDashboard, LockKeyhole, Mail, Menu,
  MoreHorizontal, Network, Plus, RefreshCw, Search, Settings2, Shield,
  ShieldAlert, ShieldCheck, SlidersHorizontal, Trash2,
  X, type LucideIcon,
} from 'lucide-react';
import type { FormEvent, ReactNode } from 'react';
import { isValidOrganizationDomain, isValidOwnerName, isValidRepositoryUrl, safeCsvCell } from './lib/security';
import { checkPwnedPassword, type PasswordExposureResult } from './lib/pwned-passwords';
import {
  Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';

type Severity = 'Critical' | 'High' | 'Medium' | 'Low';
type FindingStatus = 'Needs review' | 'Confirmed' | 'Remediated';
type FindingSource = 'GitHub scanner' | 'Breach intelligence';
type Page = 'Overview' | 'Global intelligence' | 'Repository scanner' | 'Breach intelligence' | 'Findings' | 'Notifications' | 'Reports' | 'Settings';
type Finding = {
  id: string; asset: string; owner: string; country: string; region: string;
  source: FindingSource; category: string; severity: Severity; status: FindingStatus;
  detectedAt: string; exposure: string; assetType: 'Repository' | 'Domain'; incidentDataClasses: string[];
};
type Asset = { id: string; name: string; owner: string; country: string; region: string; kind: 'GitHub repository' | 'Organization domain'; status: 'Pending verification' | 'Verified (demo)' | 'Scan queued (demo)'; createdAt: string };
type Notice = { id: string; title: string; description: string; severity: Severity; createdAt: string; read: boolean; findingId?: string };
type Report = { id: string; name: string; range: string; rowCount: number; createdAt: string };

const STORAGE_KEY = 'exposure-intelligence-demo-v2';
const countryRegions: Record<string, string[]> = {
  Australia: ['New South Wales', 'Queensland', 'Victoria'],
  Canada: ['Alberta', 'British Columbia', 'Ontario'],
  Germany: ['Bavaria', 'Berlin', 'Hesse'],
  Ghana: ['Greater Accra', 'Ashanti', 'Northern'],
  Kenya: ['Nairobi County', 'Kiambu', 'Mombasa'],
  Nigeria: ['Abuja', 'Kano', 'Lagos', 'Oyo', 'Rivers'],
  Norway: ['Oslo', 'Rogaland', 'Vestland'],
  'United Kingdom': ['England', 'Scotland', 'Wales'],
  'United States': ['California', 'New York', 'Texas', 'Virginia'],
};
const countryCodes: Record<string, string> = {
  Australia: 'AU', Canada: 'CA', Germany: 'DE', Ghana: 'GH', Kenya: 'KE',
  Nigeria: 'NG', Norway: 'NO', 'United Kingdom': 'GB', 'United States': 'US',
};
const organizations = [
  'Northstar Systems', 'Meridian Research', 'Atlas Infrastructure', 'Redwood Digital',
  'Kinetic Cloud', 'Cobalt Networks', 'Orbit Analytics', 'Fjord Technology',
  'Solace Platforms', 'Greyline Systems', 'Westbridge Labs', 'Pioneer Data',
];
const categories = [
  'Cloud access key pattern', 'Private key material', 'Database credential pattern',
  'Token-like value', 'Email appeared in known breach', 'Service credential pattern',
  'Repository secret pattern', 'Employee account in breach metadata',
];
const countries = Object.keys(countryRegions);
const countryMapPoints: Record<string, { x: number; y: number }> = {
  Australia: { x: 87.2, y: 65.6 }, Canada: { x: 20.6, y: 15 },
  Germany: { x: 52.8, y: 18.1 }, Ghana: { x: 49.7, y: 45.6 },
  Kenya: { x: 60.3, y: 50.6 }, Nigeria: { x: 52.2, y: 44.4 },
  Norway: { x: 52.8, y: 11.25 }, 'United Kingdom': { x: 49.2, y: 15.6 },
  'United States': { x: 22.8, y: 26.25 },
};
const severities: Severity[] = ['Critical', 'High', 'Medium', 'Low'];
const statuses: FindingStatus[] = ['Needs review', 'Confirmed', 'Remediated'];
const navGroups: { label: string; items: { label: Page; icon: LucideIcon }[] }[] = [
  { label: 'WORKSPACE', items: [
    { label: 'Overview', icon: LayoutDashboard },
    { label: 'Global intelligence', icon: Globe2 },
    { label: 'Repository scanner', icon: FolderGit2 },
    { label: 'Breach intelligence', icon: Fingerprint },
    { label: 'Findings', icon: FileSearch },
  ] },
  { label: 'OPERATIONS', items: [
    { label: 'Notifications', icon: Bell },
    { label: 'Reports', icon: FileCheck2 },
    { label: 'Settings', icon: Settings2 },
  ] },
];

function seededFindings(): Finding[] {
  const now = Date.now();
  return Array.from({ length: 64 }, (_, index) => {
    const country = countries[(index * 7 + 2) % countries.length];
    const region = countryRegions[country][(index * 3 + 1) % countryRegions[country].length];
    const owner = organizations[index % organizations.length];
    const isBreach = index % 3 === 1;
    const status = statuses[(index * 5 + 1) % statuses.length];
    const severity = severities[(index * 7 + 2) % severities.length];
    const daysAgo = (index * 11) % 21;
    const hoursAgo = (index * 13) % 24;
    const detectedAt = new Date(now - daysAgo * 86400000 - hoursAgo * 3600000).toISOString();
    const slug = owner.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    const asset = isBreach
      ? `security@${slug}.example`
      : `github.com/${slug}/${['platform', 'infrastructure', 'identity', 'services'][index % 4]}`;
    return {
      id: `EI-${String(2841 - index).padStart(4, '0')}`,
      asset, owner, country, region,
      source: isBreach ? 'Breach intelligence' : 'GitHub scanner',
      category: isBreach ? 'Email appeared in known breach' : categories[index % categories.length],
      severity, status, detectedAt,
      exposure: isBreach
        ? 'Breach metadata indicates this organization-controlled address appeared in a known incident. No password value is available.'
        : 'A secret-like value was detected in an authorized repository fixture. Evidence is redacted; review the source through the repository owner account.',
      assetType: isBreach ? 'Domain' : 'Repository',
      // Incident-level metadata only. This does not assert that a specific password was exposed or is known.
      incidentDataClasses: isBreach ? ['Email addresses', ...(index % 2 === 1 ? ['Passwords'] : ['Usernames'])] : [],
    } satisfies Finding;
  });
}

function seededNotices(): Notice[] {
  return [
    { id: 'NT-104', title: 'Critical repository finding requires review', description: 'A redacted secret-pattern finding is awaiting triage in an authorized repository fixture.', severity: 'Critical', createdAt: new Date(Date.now() - 16 * 60000).toISOString(), read: false, findingId: 'EI-2841' },
    { id: 'NT-103', title: 'Breach metadata check completed', description: 'A demo check returned breach metadata. No passwords were retrieved or stored.', severity: 'High', createdAt: new Date(Date.now() - 78 * 60000).toISOString(), read: false, findingId: 'EI-2840' },
    { id: 'NT-102', title: 'Repository authorization needs review', description: 'An asset registration is waiting for ownership verification.', severity: 'Medium', createdAt: new Date(Date.now() - 5 * 3600000).toISOString(), read: false },
    { id: 'NT-101', title: 'Weekly report is available', description: 'Your sample weekly exposure report is ready to export.', severity: 'Low', createdAt: new Date(Date.now() - 26 * 3600000).toISOString(), read: true },
  ];
}
function readDemoState<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    return (parsed[key] as T) ?? fallback;
  } catch { return fallback; }
}
function readSettings() {
  const fallback = { compact: false, emailAlerts: true, criticalOnly: false, retentionDays: 90 };
  try {
    const raw = localStorage.getItem(`${STORAGE_KEY}-settings`);
    return raw ? { ...fallback, ...(JSON.parse(raw) as Partial<typeof fallback>) } : fallback;
  } catch { return fallback; }
}
function persistDemoState(state: { findings: Finding[]; assets: Asset[]; notices: Notice[]; reports: Report[] }) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(state)); } catch { /* private browsing or quota: demo remains in memory */ }
}
function formatDate(value: string) {
  return new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', year: 'numeric' }).format(new Date(value));
}
function timeAgo(value: string) {
  const mins = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 60000));
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}
function downloadCsv(rows: Finding[], reportName: string) {
  const headers = ['Finding ID', 'Asset identifier', 'Organization', 'Country', 'Region', 'Source', 'Finding category', 'Severity', 'Status', 'First detected (UTC)', 'Reported incident data classes', 'Exposure summary'];
  const records = rows.map((row) => [row.id, row.asset, row.owner, row.country, row.region, row.source, row.category, row.severity, row.status, row.detectedAt, row.incidentDataClasses.join('; '), row.exposure]);
  const csv = [headers, ...records].map((line) => line.map(safeCsvCell).join(',')).join('\r\n');
  const blob = new Blob(['\uFEFF', csv], { type: 'text/csv;charset=utf-8' });
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = href;
  anchor.download = `${reportName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 1000);
}

function App() {
  const [page, setPage] = useState<Page>('Overview');
  const [mobileNav, setMobileNav] = useState(false);
  const [findings, setFindings] = useState<Finding[]>(() => readDemoState<Finding[]>('findings', seededFindings()).map((item) => ({ ...item, incidentDataClasses: Array.isArray(item.incidentDataClasses) ? item.incidentDataClasses : [] })));
  const [assets, setAssets] = useState<Asset[]>(() => readDemoState('assets', [
    { id: 'AS-021', name: 'github.com/northstar/platform', owner: 'Northstar Systems', country: 'United States', region: 'California', kind: 'GitHub repository', status: 'Verified (demo)', createdAt: new Date(Date.now() - 15 * 86400000).toISOString() },
    { id: 'AS-020', name: 'meridian.example', owner: 'Meridian Research', country: 'United Kingdom', region: 'England', kind: 'Organization domain', status: 'Verified (demo)', createdAt: new Date(Date.now() - 19 * 86400000).toISOString() },
    { id: 'AS-019', name: 'github.com/atlas/infrastructure', owner: 'Atlas Infrastructure', country: 'Canada', region: 'Ontario', kind: 'GitHub repository', status: 'Pending verification', createdAt: new Date(Date.now() - 2 * 86400000).toISOString() },
  ]));
  const [notices, setNotices] = useState<Notice[]>(() => readDemoState('notices', seededNotices()));
  const [reports, setReports] = useState<Report[]>(() => readDemoState('reports', []));
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [toast, setToast] = useState('');
  const [query, setQuery] = useState('');
  const [country, setCountry] = useState('All countries');
  const [region, setRegion] = useState('All regions');
  const [severity, setSeverity] = useState('All severities');
  const [source, setSource] = useState('All sources');
  const [status, setStatus] = useState('All statuses');
  const [pageSize, setPageSize] = useState(30);
  const [currentPage, setCurrentPage] = useState(1);
  const [showFilters, setShowFilters] = useState(false);
  const [assetModal, setAssetModal] = useState(false);
  const [assetKind, setAssetKind] = useState<Asset['kind']>('GitHub repository');
  const [assetValue, setAssetValue] = useState('');
  const [assetOwner, setAssetOwner] = useState('');
  const [assetCountry, setAssetCountry] = useState('Nigeria');
  const [assetRegion, setAssetRegion] = useState('Lagos');
  const [authorized, setAuthorized] = useState(false);
  const [breachEmail, setBreachEmail] = useState('');
  const [breachAuthorized, setBreachAuthorized] = useState(false);
  const [breachNotice, setBreachNotice] = useState('');
  const [notificationFilter, setNotificationFilter] = useState<'All' | 'Unread'>('All');
  const [settings, setSettings] = useState(readSettings);

  useEffect(() => persistDemoState({ findings, assets, notices, reports }), [findings, assets, notices, reports]);
  useEffect(() => { try { localStorage.setItem(`${STORAGE_KEY}-settings`, JSON.stringify(settings)); } catch { /* ignore */ } }, [settings]);
  useEffect(() => { if (!toast) return; const timer = window.setTimeout(() => setToast(''), 3500); return () => window.clearTimeout(timer); }, [toast]);
  useEffect(() => { if (!mobileNav) return; const onKeyDown = (event: KeyboardEvent) => { if (event.key === 'Escape') setMobileNav(false); }; window.addEventListener('keydown', onKeyDown); return () => window.removeEventListener('keydown', onKeyDown); }, [mobileNav]);

  const filteredFindings = useMemo(() => findings.filter((item) =>
    (country === 'All countries' || item.country === country) &&
    (region === 'All regions' || item.region === region) &&
    (severity === 'All severities' || item.severity === severity) &&
    (source === 'All sources' || item.source === source) &&
    (status === 'All statuses' || item.status === status) &&
    `${item.id} ${item.asset} ${item.owner} ${item.category} ${item.country} ${item.region}`.toLowerCase().includes(query.toLowerCase().trim()),
  ), [findings, country, region, severity, source, status, query]);
  const totalPages = Math.max(1, Math.ceil(filteredFindings.length / pageSize));
  const pageFindings = filteredFindings.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const criticalCount = findings.filter((item) => item.severity === 'Critical' && item.status !== 'Remediated').length;
  const openCount = findings.filter((item) => item.status !== 'Remediated').length;
  const unreadCount = notices.filter((item) => !item.read).length;
  const recentCount = findings.filter((item) => Date.now() - new Date(item.detectedAt).getTime() < 7 * 86400000).length;
  const regionOptions = country === 'All countries' ? [] : countryRegions[country] ?? [];

  function announce(message: string) { setToast(message); }
  function goTo(next: Page) {
    setPage(next); setMobileNav(false); setCurrentPage(1);
    if (next === 'Findings') { setCountry('All countries'); setRegion('All regions'); }
  }
  function resetFilters() {
    setQuery(''); setCountry('All countries'); setRegion('All regions'); setSeverity('All severities'); setSource('All sources'); setStatus('All statuses'); setCurrentPage(1);
  }
  function exportFindings(rows: Finding[], title: string) {
    downloadCsv(rows, title);
    const report: Report = { id: `RP-${Date.now().toString().slice(-7)}`, name: title, range: 'Current filters', rowCount: rows.length, createdAt: new Date().toISOString() };
    setReports((previous) => [report, ...previous].slice(0, 30));
    announce(`CSV generated: ${rows.length} redacted records.`);
  }
  function registerAsset() {
    const value = assetValue.trim();
    const valid = assetKind === 'GitHub repository' ? isValidRepositoryUrl(value) : isValidOrganizationDomain(value);
    if (!valid) { announce(assetKind === 'GitHub repository' ? 'Enter a valid HTTPS GitHub repository URL.' : 'Enter a valid organization domain.'); return; }
    if (!authorized || !isValidOwnerName(assetOwner)) { announce('Confirm authorization and enter an owner name between 2 and 120 characters.'); return; }
    const normalizedName = assetKind === 'GitHub repository' ? value.replace(/\/$/, '') : value.toLowerCase();
    if (assets.some((item) => item.kind === assetKind && item.name.toLowerCase() === normalizedName.toLowerCase())) { announce('This asset is already registered in the preview workspace.'); return; }
    const asset: Asset = { id: `AS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`, name: normalizedName, owner: assetOwner.trim(), country: assetCountry, region: assetRegion, kind: assetKind, status: 'Pending verification', createdAt: new Date().toISOString() };
    setAssets((previous) => [asset, ...previous]);
    setAssetModal(false); setAssetValue(''); setAssetOwner(''); setAuthorized(false);
    announce('Asset registered locally. Ownership verification is still required.');
  }
  function runDemoScan(asset: Asset) {
    setAssets((previous) => previous.map((item) => item.id === asset.id ? { ...item, status: 'Scan queued (demo)' } : item));
    announce('Demo scan job queued locally. No repository or external system was contacted.');
  }
  function submitBreachCheck() {
    const email = breachEmail.trim().toLowerCase();
    const valid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
    if (!valid) { setBreachNotice('Enter a valid email address.'); return; }
    if (!breachAuthorized) { setBreachNotice('Confirm that you are authorized to check this account.'); return; }
    setBreachNotice('Demo mode: no breach provider is connected, so no live lookup was performed. Connect an approved HIBP API key on the server to enable real checks.');
    setBreachEmail(''); setBreachAuthorized(false);
  }
  function markNoticeRead(id: string) { setNotices((previous) => previous.map((item) => item.id === id ? { ...item, read: true } : item)); }
  function markAllRead() { setNotices((previous) => previous.map((item) => ({ ...item, read: true }))); announce('All notifications marked as read.'); }

  return (
    <div className={`app-shell ${settings.compact ? 'compact-density' : ''}`}>
      <aside className={`sidebar ${mobileNav ? 'sidebar-open' : ''}`}>
        <div className="brand-lockup">
          <div className="brand-symbol"><Shield size={19} strokeWidth={1.8} /><span /></div>
          <div className="brand-wordmark"><strong>EXPOSURE<span>.</span></strong><small>INTELLIGENCE</small></div>
          <button className="icon-button mobile-close" onClick={() => setMobileNav(false)} aria-label="Close navigation"><X size={17} /></button>
        </div>
        <div className="workspace-switch"><div className="workspace-avatar">EI</div><div className="workspace-copy"><strong>Security workspace</strong><span>Local demo environment</span></div><ChevronDown size={14} /></div>
        {navGroups.map((group) => <div className="nav-group" key={group.label}><div className="nav-label">{group.label}</div><nav>{group.items.map((item) => <button key={item.label} className={`nav-item ${page === item.label ? 'active' : ''}`} onClick={() => goTo(item.label)}><item.icon size={17} strokeWidth={1.8} /><span>{item.label}</span>{item.label === 'Notifications' && unreadCount > 0 && <span className="nav-count">{unreadCount}</span>}</button>)}</nav></div>)}
        <div className="sidebar-bottom">
          <div className="environment-card"><div className="environment-head"><span className="environment-dot" /> ENVIRONMENT</div><strong>Demo mode</strong><p>External services are not connected.</p><div className="environment-foot"><LockKeyhole size={12} /> No live scans running</div></div>
          <button className="profile-row" onClick={() => goTo('Settings')}><div className="profile-avatar">AD</div><div><strong>Admin preview</strong><span>Local workspace</span></div><Settings2 size={16} /></button>
        </div>
      </aside>
      <AnimatePresence>{mobileNav && <motion.button className="mobile-scrim" aria-label="Close navigation" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setMobileNav(false)} />}</AnimatePresence>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left"><button className="icon-button mobile-menu" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu size={18} /></button><div className="breadcrumb">Workspace <span>/</span> <strong>{page}</strong></div></div>
          <div className="topbar-right"><div className="demo-indicator"><span /> DEMO ENVIRONMENT</div><button className="icon-button" onClick={() => goTo('Notifications')} aria-label={`Notifications, ${unreadCount} unread`}><Bell size={17} />{unreadCount > 0 && <i className="notification-dot" />}</button><div className="top-divider" /><button className="top-avatar" onClick={() => goTo('Settings')} aria-label="Open settings">AD</button></div>
        </header>
        <div className="page-content">
          <AnimatePresence mode="wait">
            <motion.div key={page} initial={{ opacity: 0, y: 7 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -4 }} transition={{ duration: 0.18, ease: 'easeOut' }}>
              {page === 'Overview' && <OverviewPage findings={findings} openCount={openCount} criticalCount={criticalCount} recentCount={recentCount} unreadCount={unreadCount} onNavigate={goTo} onSelect={setSelectedFinding} onExport={() => exportFindings(findings, 'Exposure overview')} />}
              {page === 'Global intelligence' && <GlobalPage findings={findings} onCountry={(value, regionValue) => { setCountry(value); setRegion(regionValue ?? 'All regions'); setCurrentPage(1); setPage('Findings'); }} />}
              {page === 'Repository scanner' && <ScannerPage assets={assets} onAdd={() => setAssetModal(true)} onScan={runDemoScan} onClear={(id) => setAssets((previous) => previous.filter((asset) => asset.id !== id))} />}
              {page === 'Breach intelligence' && <BreachPage email={breachEmail} setEmail={setBreachEmail} authorized={breachAuthorized} setAuthorized={setBreachAuthorized} notice={breachNotice} onSubmit={submitBreachCheck} />}
              {page === 'Findings' && <FindingsPage findings={pageFindings} total={filteredFindings.length} page={currentPage} totalPages={totalPages} pageSize={pageSize} setPageSize={(size) => { setPageSize(size); setCurrentPage(1); }} setPage={setCurrentPage} selectedFilters={{ query, country, region, severity, source, status }} handlers={{ setQuery, setCountry, setRegion, setSeverity, setSource, setStatus, resetFilters }} showFilters={showFilters} setShowFilters={setShowFilters} onSelect={setSelectedFinding} onExport={() => exportFindings(filteredFindings, 'Exposure findings')} />}
              {page === 'Notifications' && <NotificationsPage notices={notificationFilter === 'Unread' ? notices.filter((notice) => !notice.read) : notices} filter={notificationFilter} setFilter={setNotificationFilter} onRead={markNoticeRead} onReadAll={markAllRead} onOpenFinding={(id) => { const match = findings.find((finding) => finding.id === id); if (match) setSelectedFinding(match); }} />}
              {page === 'Reports' && <ReportsPage reports={reports} findings={findings} onExport={() => exportFindings(findings, 'Exposure full report')} />}
              {page === 'Settings' && <SettingsPage settings={settings} setSettings={setSettings} onReset={() => { localStorage.removeItem(STORAGE_KEY); localStorage.removeItem(`${STORAGE_KEY}-settings`); window.location.reload(); }} />}
            </motion.div>
          </AnimatePresence>
          <footer className="page-footer"><span>EXPOSURE INTELLIGENCE <b>·</b> LOCAL PREVIEW</span><span><span className="footer-dot" /> No external services connected <b>·</b> v0.4.0</span></footer>
        </div>
      </main>

      <AnimatePresence>{assetModal && <AssetModal kind={assetKind} setKind={setAssetKind} value={assetValue} setValue={setAssetValue} owner={assetOwner} setOwner={setAssetOwner} country={assetCountry} setCountry={(value) => { setAssetCountry(value); setAssetRegion(countryRegions[value]?.[0] ?? ''); }} region={assetRegion} setRegion={setAssetRegion} authorized={authorized} setAuthorized={setAuthorized} onClose={() => setAssetModal(false)} onSubmit={registerAsset} />}</AnimatePresence>
      <AnimatePresence>{selectedFinding && <FindingDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} onRemediate={() => { setFindings((previous) => previous.map((item) => item.id === selectedFinding.id ? { ...item, status: 'Remediated' } : item)); setSelectedFinding(null); announce('Demo finding marked as remediated locally.'); }} />}</AnimatePresence>
      <AnimatePresence>{toast && <motion.div className="toast" role="status" initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 8 }}><CheckCircle2 size={16} />{toast}</motion.div>}</AnimatePresence>
    </div>
  );
}

function PageHeading({ eyebrow, title, description, action }: { eyebrow: string; title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" />{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action && <div className="heading-actions">{action}</div>}</div>;
}
function Button({ children, variant = 'secondary', onClick, disabled, type = 'button' }: { children: ReactNode; variant?: 'primary' | 'secondary' | 'quiet' | 'danger'; onClick?: () => void; disabled?: boolean; type?: 'button' | 'submit' }) {
  return <button type={type} disabled={disabled} className={`button button-${variant}`} onClick={onClick}>{children}</button>;
}
function MetricCard({ label, value, note, icon: Icon, tone = 'neutral', change }: { label: string; value: string; note: string; icon: LucideIcon; tone?: string; change?: string }) {
  return <motion.article className="metric-card" whileHover={{ y: -2 }} transition={{ duration: 0.16 }}><div className="metric-top"><span>{label}</span><span className={`metric-icon ${tone}`}><Icon size={17} strokeWidth={1.8} /></span></div><div className="metric-value">{value}</div><div className="metric-foot">{change && <strong>{change}</strong>}<span>{note}</span></div></motion.article>;
}
function OverviewPage({ findings, openCount, criticalCount, recentCount, unreadCount, onNavigate, onSelect, onExport }: { findings: Finding[]; openCount: number; criticalCount: number; recentCount: number; unreadCount: number; onNavigate: (page: Page) => void; onSelect: (finding: Finding) => void; onExport: () => void }) {
  const [range, setRange] = useState('7 days');
  const chartData = useMemo(() => {
    const length = range === '7 days' ? 7 : range === '14 days' ? 14 : 30;
    return Array.from({ length }, (_, index) => {
    const date = new Date(); date.setDate(date.getDate() - (length - index - 1));
    const day = date.toISOString().slice(0, 10);
    const detected = findings.filter((item) => item.detectedAt.slice(0, 10) === day).length;
    const resolved = findings.filter((item) => item.status === 'Remediated' && item.detectedAt.slice(0, 10) === day).length;
    return { day: new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric' }).format(date), detected, resolved };
    });
  }, [findings, range]);
  const openCritical = findings.filter((item) => item.severity === 'Critical' && item.status !== 'Remediated').length;
  const recent = [...findings].sort((a, b) => b.detectedAt.localeCompare(a.detectedAt)).slice(0, 6);
  const totals = severities.map((name) => ({ name, count: findings.filter((item) => item.severity === name && item.status !== 'Remediated').length }));
  const maxSeverity = Math.max(1, ...totals.map((item) => item.count));
  return <>
    <PageHeading eyebrow="SECURITY OPERATIONS CENTER" title="Security overview" description="A current view of exposure across your authorized assets." action={<><Button onClick={onExport}><Download size={15} /> Export CSV</Button><Button variant="primary" onClick={() => onNavigate('Repository scanner')}><Plus size={15} /> Register asset</Button></>} />
    <div className="scope-strip"><div className="scope-icon"><LockKeyhole size={16} /></div><div><strong>Authorized monitoring only</strong><span>Only assets that your organization owns or is explicitly authorized to assess belong in this workspace.</span></div><span className="preview-label">SAMPLE DATA</span></div>
    <section className="metrics-grid">
      <MetricCard label="Findings in workspace" value={String(findings.length).padStart(2, '0')} note="Fictional preview records" icon={FileSearch} tone="blue" />
      <MetricCard label="Open findings" value={String(openCount).padStart(2, '0')} note="Require triage or remediation" icon={ShieldAlert} tone="amber" change="Active" />
      <MetricCard label="Critical findings" value={String(criticalCount).padStart(2, '0')} note="Open critical-severity records" icon={AlertTriangle} tone="red" />
      <MetricCard label="Detected in 7 days" value={String(recentCount).padStart(2, '0')} note="Based on sample timestamps" icon={Activity} tone="green" change={`${unreadCount} unread alerts`} />
    </section>
    <section className="overview-grid">
      <article className="panel trend-panel"><div className="panel-header"><div><div className="panel-kicker">ACTIVITY TRENDS</div><h2>Detection and remediation</h2><p>Daily findings grouped by sample detection timestamp.</p></div><select className="period-select" value={range} onChange={(event) => setRange(event.target.value)} aria-label="Chart period"><option>7 days</option><option>14 days</option><option>30 days</option></select></div><div className="chart-legend"><span><i className="legend-dot detected" /> Detected</span><span><i className="legend-dot resolved" /> Remediated</span></div><div className="chart-wrap"><ResponsiveContainer width="100%" height="100%"><AreaChart data={chartData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}><defs><linearGradient id="detectedFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#79b69a" stopOpacity={0.2} /><stop offset="100%" stopColor="#79b69a" stopOpacity={0} /></linearGradient><linearGradient id="resolvedFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#7b9db3" stopOpacity={0.14} /><stop offset="100%" stopColor="#7b9db3" stopOpacity={0} /></linearGradient></defs><CartesianGrid stroke="#202b34" vertical={false} /><XAxis dataKey="day" axisLine={false} tickLine={false} tick={{ fill: '#78868e', fontSize: 10 }} dy={8} minTickGap={18} /><YAxis axisLine={false} tickLine={false} tick={{ fill: '#78868e', fontSize: 10 }} allowDecimals={false} /><Tooltip contentStyle={{ background: '#111a21', border: '1px solid #2c3942', borderRadius: 7, color: '#e8eeea', fontSize: 11 }} /><Area type="monotone" dataKey="detected" name="Detected" stroke="#82b89d" strokeWidth={2} fill="url(#detectedFill)" /><Area type="monotone" dataKey="resolved" name="Remediated" stroke="#7b9db3" strokeWidth={2} fill="url(#resolvedFill)" /></AreaChart></ResponsiveContainer></div><div className="chart-caption"><span><span className="caption-dot" /> Demo data generated locally</span><span>{chartData.length} day window</span></div></article>
      <article className="panel distribution-panel"><div className="panel-header"><div><div className="panel-kicker">RISK PROFILE</div><h2>Open severity mix</h2><p>Unresolved records by severity.</p></div><button className="icon-button" onClick={() => onNavigate('Findings')} aria-label="Open findings"><ArrowUpRight size={16} /></button></div><div className="severity-total"><strong>{openCount}</strong><span>open findings</span></div><div className="severity-bars">{totals.map((item) => <div className="severity-row" key={item.name}><div><span>{item.name}</span><strong>{String(item.count).padStart(2, '0')}</strong></div><div className="bar-track"><i className={item.name.toLowerCase()} style={{ width: `${item.count / maxSeverity * 100}%` }} /></div></div>)}</div><div className="distribution-foot"><span><span className="caption-dot" /> Derived from preview records</span><button onClick={() => onNavigate('Findings')}>Review findings <ArrowRight size={13} /></button></div></article>
    </section>
    <section className="panel findings-panel"><div className="section-heading"><div><div className="panel-kicker">LATEST ACTIVITY</div><h2>Recent findings <span className="count-chip">{recent.length}</span></h2><p>Latest records in the local sample dataset.</p></div><Button onClick={() => onNavigate('Findings')}>All findings <ArrowUpRight size={14} /></Button></div><FindingTable rows={recent} onSelect={onSelect} compact /></section>
    <div className="disclaimer-line"><AlertCircle size={14} /> This workspace currently uses fictional sample records. No live security scans or breach lookups have been performed.</div>
  </>;
}

function GlobalPage({ findings, onCountry }: { findings: Finding[]; onCountry: (country: string, region?: string) => void }) {
  const [selected, setSelected] = useState('All countries');
  const [selectedRegion, setSelectedRegion] = useState('All regions');
  const regionFilterOptions = selected === 'All countries' ? [] : countryRegions[selected] ?? [];
  const scopedFindings = findings.filter((item) => (selected === 'All countries' || item.country === selected) && (selectedRegion === 'All regions' || item.region === selectedRegion));
  const groups = countries.map((name) => ({ country: name, code: countryCodes[name], findings: scopedFindings.filter((item) => item.country === name), open: scopedFindings.filter((item) => item.country === name && item.status !== 'Remediated').length }));
  const visible = selected === 'All countries' ? groups : groups.filter((item) => item.country === selected);
  return <>
    <PageHeading eyebrow="GEOGRAPHIC INTELLIGENCE" title="Global intelligence" description="Compare authorized asset findings by documented organization location." action={<div className="global-filter-controls"><select className="period-select country-select" value={selected} onChange={(event) => { setSelected(event.target.value); setSelectedRegion('All regions'); }} aria-label="Filter by country"><option>All countries</option>{countries.map((country) => <option key={country}>{country}</option>)}</select><select className="period-select country-select" value={selectedRegion} disabled={selected === 'All countries'} onChange={(event) => setSelectedRegion(event.target.value)} aria-label="Filter by state or region"><option>All regions</option>{regionFilterOptions.map((region) => <option key={region}>{region}</option>)}</select></div>} />
    <div className="scope-strip"><div className="scope-icon"><Globe2 size={16} /></div><div><strong>Geography is asset metadata</strong><span>Country and region reflect registered organization or asset details, never inferred personal location.</span></div><span className="preview-label">SAMPLE DATA</span></div>
    <div className="global-summary-grid"><MetricCard label="Countries represented" value={String(groups.filter((item) => item.findings.length > 0).length).padStart(2, '0')} note="In current preview dataset" icon={Globe2} tone="blue" /><MetricCard label="Assets represented" value={String(new Set(scopedFindings.map((item) => item.asset)).size).padStart(2, '0')} note="Deduplicated identifiers in selected scope" icon={Building2} tone="green" /><MetricCard label="Open findings" value={String(scopedFindings.filter((item) => item.status !== 'Remediated').length).padStart(2, '0')} note="In selected scope" icon={ShieldAlert} tone="amber" /></div>
    <section className="panel world-map-panel"><div className="panel-header"><div><div className="panel-kicker">REGISTERED ASSET FOOTPRINT</div><h2>Global distribution</h2><p>Geographic aggregation from registered asset metadata.</p></div><div className="map-key"><span className="map-key-dot" /> Registered assets</div></div><div className="world-map-viewport"><img className="world-map-image" src="/world-map.svg" alt="Map of world country borders and coastlines" />{visible.filter((item) => item.findings.length > 0).map((item) => { const point = countryMapPoints[item.country]; return <motion.button key={item.country} className={`world-map-marker ${item.open > 0 ? 'has-open' : ''}`} style={{ left: `${point.x}%`, top: `${point.y}%` }} title={`${item.country}: ${item.findings.length} sample findings, ${item.open} open`} aria-label={`Show ${item.country}: ${item.findings.length} sample findings, ${item.open} open`} whileHover={{ scale: 1.16 }} whileTap={{ scale: 0.94 }} onClick={() => onCountry(item.country, selectedRegion)}><span className="world-map-marker-core" /><span className="world-map-marker-ring" /></motion.button>; })}</div><div className="map-caption"><span>Country markers are approximate map centroids.</span><span>Click a marker to filter findings.</span></div></section>
    <section className="country-grid">{visible.map((item, index) => <motion.button key={item.country} className="country-card" whileHover={{ y: -2 }} onClick={() => onCountry(item.country, selectedRegion)}><div className="country-card-top"><div className="country-code">{item.code}</div><span className="country-rank">{String(index + 1).padStart(2, '0')}</span></div><h3>{item.country}</h3><p>{item.findings.length} sample findings · {item.open} open</p><div className="country-meter"><i style={{ width: `${Math.max(5, item.open / Math.max(1, ...groups.map((x) => x.open)) * 100)}%` }} /></div><span className="country-card-link">View country findings <ArrowUpRight size={13} /></span></motion.button>)}</section>
    <div className="disclaimer-line"><AlertCircle size={14} /> This is not a map of individuals or publicly harvested email addresses. Country breakdowns are limited to registered demo assets.</div>
  </>;
}

function ScannerPage({ assets, onAdd, onScan, onClear }: { assets: Asset[]; onAdd: () => void; onScan: (asset: Asset) => void; onClear: (id: string) => void }) {
  return <>
    <PageHeading eyebrow="REPOSITORY SECURITY" title="Repository scanner" description="Register GitHub repositories and organization domains for authorized monitoring." action={<Button variant="primary" onClick={onAdd}><Plus size={15} /> Register asset</Button>} />
    <div className="scope-strip"><div className="scope-icon"><LockKeyhole size={16} /></div><div><strong>Ownership verification comes first</strong><span>Scans remain unavailable until the API verifies access and asset authorization.</span></div><span className="preview-label">DEMO WORKFLOW</span></div>
    <div className="scanner-overview"><article className="panel scanner-callout"><div className="scanner-icon"><FolderGit2 size={23} /></div><div className="panel-kicker">GITHUB INTEGRATION</div><h2>Connect repositories you control</h2><p>The production integration will use a GitHub App installation and repository-scoped permissions. The preview does not access GitHub.</p><div className="scanner-tags"><span>Least privilege</span><span>Owner verified</span><span>Redacted results</span></div><Button variant="primary" onClick={onAdd}><Plus size={15} /> Register repository</Button></article><article className="panel scanner-callout"><div className="scanner-icon domain"><Network size={22} /></div><div className="panel-kicker">DOMAIN MONITORING</div><h2>Verify organization domains</h2><p>Production monitoring will require a DNS TXT challenge or equivalent proof before domain-level intelligence can be enabled.</p><div className="scanner-tags"><span>DNS challenge</span><span>Verified contact</span><span>Audit logged</span></div><Button onClick={onAdd}><Plus size={15} /> Register domain</Button></article></div>
    <section className="panel asset-panel"><div className="section-heading"><div><div className="panel-kicker">ASSET INVENTORY</div><h2>Registered assets <span className="count-chip">{assets.length}</span></h2><p>Ownership and scan status for this local workspace.</p></div></div><div className="table-scroll"><table><thead><tr><th>ASSET</th><th>OWNER</th><th>LOCATION</th><th>TYPE</th><th>STATUS</th><th>ADDED</th><th>ACTIONS</th></tr></thead><tbody>{assets.map((asset) => <tr key={asset.id}><td><div className="asset-table-name"><strong>{asset.name}</strong><small>{asset.id}</small></div></td><td>{asset.owner}</td><td>{asset.region}, {asset.country}</td><td><span className="source-tag">{asset.kind === 'GitHub repository' ? <FolderGit2 size={12} /> : <Globe2 size={12} />}{asset.kind}</span></td><td><StatusPill value={asset.status} /></td><td>{formatDate(asset.createdAt)}</td><td><div className="table-actions">{asset.status === 'Verified (demo)' ? <Button variant="quiet" onClick={() => onScan(asset)}><Activity size={13} /> Queue demo scan</Button> : <span className="muted-small">Verification required</span>}<button className="icon-button subtle-danger" aria-label={`Remove ${asset.name}`} onClick={() => onClear(asset.id)}><Trash2 size={14} /></button></div></td></tr>)}</tbody></table>{assets.length === 0 && <div className="empty-panel">No registered assets. Add a repository or domain to begin.</div>}</div></section>
    <div className="integration-note"><BookOpen size={16} /><div><strong>Production scanner boundary</strong><p>Worker jobs will accept verified internal asset IDs only. No arbitrary URL scanning, open-ended crawling, or secret-value export is supported.</p></div></div>
  </>;
}

function BreachPage({ email, setEmail, authorized, setAuthorized, notice, onSubmit }: { email: string; setEmail: (value: string) => void; authorized: boolean; setAuthorized: (value: boolean) => void; notice: string; onSubmit: () => void }) {
  const [password, setPassword] = useState('');
  const [passwordAuthorized, setPasswordAuthorized] = useState(false);
  const [passwordChecking, setPasswordChecking] = useState(false);
  const [passwordResult, setPasswordResult] = useState<PasswordExposureResult | null>(null);
  const [passwordError, setPasswordError] = useState('');

  async function submitPasswordCheck(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPasswordResult(null);
    setPasswordError('');
    if (!passwordAuthorized) {
      setPasswordError('Confirm that this is your password or that you are explicitly authorized to check it.');
      return;
    }
    if (!password) {
      setPasswordError('Enter a password to check.');
      return;
    }
    setPasswordChecking(true);
    try {
      const result = await checkPwnedPassword(password);
      setPasswordResult(result);
    } catch (error) {
      setPasswordError(error instanceof Error ? error.message : 'Password screening failed. Try again later.');
    } finally {
      // Clear the entered password from component state immediately after the one-time check.
      setPassword('');
      setPasswordAuthorized(false);
      setPasswordChecking(false);
    }
  }

  return <>
    <PageHeading eyebrow="BREACH INTELLIGENCE" title="Breach intelligence" description="Check authorized accounts against breach metadata and review the limits of each signal." />
    <div className="scope-strip"><div className="scope-icon"><Fingerprint size={16} /></div><div><strong>Breach metadata is not a password disclosure</strong><span>HIBP breach lookups identify known incidents and exposed data classes. They do not return account passwords.</span></div><a href="https://haveibeenpwned.com/API/v3" target="_blank" rel="noreferrer">API reference <ExternalLink size={12} /></a></div>
    <div className="breach-layout"><article className="panel breach-check-card"><div className="panel-kicker">AUTHORIZED ACCOUNT CHECK</div><h2>Check an account address</h2><p>Use only an address you own or are explicitly authorized to assess. This preview validates the input but does not contact a breach provider.</p><form onSubmit={(event) => { event.preventDefault(); onSubmit(); }}><label className="field-label" htmlFor="breach-email">Email address</label><div className="input-with-icon"><Mail size={16} /><input id="breach-email" type="email" autoComplete="off" maxLength={254} required value={email} onChange={(event) => setEmail(event.target.value)} placeholder="security@your-organization.com" /></div><label className="consent-row"><input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} /><span>I confirm that I own this account or have documented authorization to check it.</span></label><Button type="submit" variant="primary"><Search size={15} /> Validate check request</Button>{notice && <div className="inline-feedback" role="status"><AlertCircle size={15} />{notice}</div>}</form></article>
      <article className="panel methodology-card"><div className="panel-kicker">SIGNAL INTERPRETATION</div><h2>What the provider can tell us</h2><div className="method-row"><span className="method-icon"><DatabaseIcon /></span><div><strong>Known breach appearance</strong><p>Whether the account identifier appeared in breach metadata accessible to the authenticated account.</p></div><BadgeCheck size={16} /></div><div className="method-row"><span className="method-icon"><FileSearch size={17} /></span><div><strong>Exposed data classes</strong><p>Incident-level categories such as email addresses, usernames or passwords, where the source reports them. This is not an individual password disclosure.</p></div><BadgeCheck size={16} /></div><div className="method-row"><span className="method-icon"><LockKeyhole size={17} /></span><div><strong>Password exposure screening</strong><p>Only a password the account owner submits in a first-party flow can be checked using Pwned Passwords k-anonymity.</p></div><BadgeCheck size={16} /></div></article></div>
    <section className="panel password-check-panel">
      <div className="password-check-copy">
        <div className="panel-kicker">PASSWORD EXPOSURE SCREENING</div>
        <h2>Check a password against known breach data</h2>
        <p>This checks a password supplied by its owner against the Pwned Passwords corpus. It does not reveal passwords from breaches or connect a password to an email address.</p>
        <div className="password-privacy-note"><ShieldCheck size={16} /><span>The full password and complete hash stay in this browser. Only a five-character SHA-1 hash prefix is sent to HIBP; the match is performed locally.</span></div>
      </div>
      <form className="password-check-form" onSubmit={submitPasswordCheck}>
        <label className="field-label" htmlFor="owner-password-check">Password to check</label>
        <input id="owner-password-check" type="password" autoComplete="off" maxLength={1024} value={password} onChange={(event) => { setPassword(event.target.value); setPasswordResult(null); setPasswordError(''); }} placeholder="Enter a password you control" required />
        <label className="consent-row"><input type="checkbox" checked={passwordAuthorized} onChange={(event) => setPasswordAuthorized(event.target.checked)} /><span>I own this password or have explicit authorization to check it.</span></label>
        <Button type="submit" variant="primary" disabled={passwordChecking || !password || !passwordAuthorized}>{passwordChecking ? <RefreshCw size={15} className="spin-icon" /> : <LockKeyhole size={15} />}{passwordChecking ? 'Checking locally and querying hash range…' : 'Check password exposure'}</Button>
        {passwordError && <div className="inline-feedback" role="alert"><AlertCircle size={15} />{passwordError}</div>}
        {passwordResult && <div className={`password-result ${passwordResult.found ? 'is-exposed' : 'not-found'}`} role="status"><div className="password-result-icon">{passwordResult.found ? <AlertTriangle size={18} /> : <ShieldCheck size={18} />}</div><div><strong>{passwordResult.found ? 'This password appears in the known-compromised corpus.' : 'No match was found in the checked corpus.'}</strong><p>{passwordResult.found ? `The same password hash appears ${passwordResult.prevalence.toLocaleString()} time(s) in the dataset. Change it anywhere you use it and enable MFA.` : 'This is not proof that a password is safe or has never been exposed. Use a unique password and MFA.'}</p><small>This result applies to the password string only. It does not establish which email account, if any, used it.</small></div></div>}
      </form>
    </section>
    <section className="panel explanation-panel"><div className="panel-kicker">IMPORTANT LIMITATION</div><h2>Do not infer that an account's password is known</h2><p>An email breach match does not identify the password used by that account. HIBP explicitly states that it has no endpoints that return passwords for an account. Pwned Passwords checks whether the exact password supplied by the owner appears in a separate password corpus.</p><a href="https://haveibeenpwned.com/Passwords" target="_blank" rel="noreferrer">Read about Pwned Passwords <ExternalLink size={13} /></a></section>
  </>;
}
function DatabaseIcon() { return <HardDrive size={17} />; }

function FindingsPage({ findings, total, page, totalPages, pageSize, setPageSize, setPage, selectedFilters, handlers, showFilters, setShowFilters, onSelect, onExport }: { findings: Finding[]; total: number; page: number; totalPages: number; pageSize: number; setPageSize: (value: number) => void; setPage: (value: number | ((previous: number) => number)) => void; selectedFilters: { query: string; country: string; region: string; severity: string; source: string; status: string }; handlers: { setQuery: (value: string) => void; setCountry: (value: string) => void; setRegion: (value: string) => void; setSeverity: (value: string) => void; setSource: (value: string) => void; setStatus: (value: string) => void; resetFilters: () => void }; showFilters: boolean; setShowFilters: (value: boolean) => void; onSelect: (finding: Finding) => void; onExport: () => void }) {
  const currentStart = total === 0 ? 0 : (page - 1) * pageSize + 1;
  return <>
    <PageHeading eyebrow="SECURITY FINDINGS" title="Findings" description="Search, filter, triage and export redacted security observations." action={<Button onClick={onExport}><Download size={15} /> Export filtered CSV</Button>} />
    <section className="panel findings-panel full-findings"><div className="table-toolbar"><div className="search-field"><Search size={15} /><input value={selectedFilters.query} onChange={(event) => { handlers.setQuery(event.target.value); setPage(1); }} placeholder="Search finding, asset, owner or location" aria-label="Search findings" /></div><div className="toolbar-actions"><select value={selectedFilters.country} onChange={(event) => { handlers.setCountry(event.target.value); handlers.setRegion('All regions'); setPage(1); }} aria-label="Country"><option>All countries</option>{countries.map((name) => <option key={name}>{name}</option>)}</select><button className={`filter-button ${showFilters ? 'filter-active' : ''}`} onClick={() => setShowFilters(!showFilters)}><SlidersHorizontal size={14} /> Filters</button><button className="icon-button export-icon" onClick={onExport} aria-label="Export CSV"><Download size={16} /></button></div></div>
      <AnimatePresence initial={false}>{showFilters && <motion.div className="filter-drawer" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.18 }}><label>Region<select value={selectedFilters.region} disabled={selectedFilters.country === 'All countries'} onChange={(event) => { handlers.setRegion(event.target.value); setPage(1); }}><option>All regions</option>{(countryRegions[selectedFilters.country] ?? []).map((name) => <option key={name}>{name}</option>)}</select></label><label>Severity<select value={selectedFilters.severity} onChange={(event) => { handlers.setSeverity(event.target.value); setPage(1); }}><option>All severities</option>{severities.map((name) => <option key={name}>{name}</option>)}</select></label><label>Source<select value={selectedFilters.source} onChange={(event) => { handlers.setSource(event.target.value); setPage(1); }}><option>All sources</option><option>GitHub scanner</option><option>Breach intelligence</option></select></label><label>Status<select value={selectedFilters.status} onChange={(event) => { handlers.setStatus(event.target.value); setPage(1); }}><option>All statuses</option>{statuses.map((name) => <option key={name}>{name}</option>)}</select></label><button onClick={handlers.resetFilters}>Reset filters</button></motion.div>}</AnimatePresence>
      <FindingTable rows={findings} onSelect={onSelect} /><div className="table-footer"><span>Showing <strong>{currentStart}–{Math.min(page * pageSize, total)}</strong> of <strong>{total}</strong> results</span><div className="pagination"><label>Rows<select value={pageSize} onChange={(event) => setPageSize(Number(event.target.value))}><option value={30}>30</option><option value={40}>40</option><option value={50}>50</option></select></label><button disabled={page <= 1} onClick={() => setPage((value) => Math.max(1, value - 1))} aria-label="Previous page"><ChevronLeft size={15} /></button><span>{page} / {totalPages}</span><button disabled={page >= totalPages} onClick={() => setPage((value) => Math.min(totalPages, value + 1))} aria-label="Next page"><ChevronRight size={15} /></button></div></div></section>
    <div className="disclaimer-line"><LockKeyhole size={14} /> Exports include finding metadata only. Passwords, tokens and raw secret evidence are never included.</div>
  </>;
}

function FindingTable({ rows, onSelect, compact = false }: { rows: Finding[]; onSelect: (finding: Finding) => void; compact?: boolean }) {
  return <div className="table-scroll"><table><thead><tr><th>FINDING</th><th>ASSET / ORGANIZATION</th><th>SOURCE</th><th>SEVERITY</th><th>STATUS</th><th>DETECTED</th><th /></tr></thead><tbody>{rows.length ? rows.map((row, index) => <motion.tr key={row.id} layout initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.14, delay: Math.min(index * 0.012, 0.12) }} onClick={() => onSelect(row)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelect(row); } }} tabIndex={0} aria-label={`Open finding ${row.id}`}><td><span className="finding-id">{row.id}</span></td><td><div className="asset-cell"><strong>{row.asset}</strong><span>{row.owner} · {row.region}, {row.country}</span></div></td><td><span className={`source-tag ${row.source === 'GitHub scanner' ? 'github-tag' : 'breach-tag'}`}>{row.source === 'GitHub scanner' ? <FolderGit2 size={12} /> : <Fingerprint size={12} />}{row.source}</span></td><td><SeverityBadge value={row.severity} /></td><td><StatusPill value={row.status} /></td><td><span className="detected-time"><Clock3 size={12} />{timeAgo(row.detectedAt)}</span></td><td><button className="row-more" onClick={(event) => { event.stopPropagation(); onSelect(row); }} aria-label={`View ${row.id}`}><MoreHorizontal size={16} /></button></td></motion.tr>) : <tr><td colSpan={7} className="empty-state">No findings match these filters.</td></tr>}</tbody></table></div>;
}
function SeverityBadge({ value }: { value: Severity }) { return <span className={`severity-badge ${value.toLowerCase()}`}><i />{value}</span>; }
function StatusPill({ value }: { value: FindingStatus | Asset['status'] }) { const className = value.toLowerCase().replace(/[^a-z]+/g, '-'); return <span className={`status-badge ${className}`}><i />{value}</span>; }

function NotificationsPage({ notices, filter, setFilter, onRead, onReadAll, onOpenFinding }: { notices: Notice[]; filter: 'All' | 'Unread'; setFilter: (value: 'All' | 'Unread') => void; onRead: (id: string) => void; onReadAll: () => void; onOpenFinding: (id: string) => void }) {
  return <>
    <PageHeading eyebrow="ALERT MANAGEMENT" title="Notifications" description="Review local alert fixtures and their associated security records." action={<Button onClick={onReadAll}><Check size={15} /> Mark all read</Button>} />
    <div className="notification-controls"><div className="segmented-control"><button className={filter === 'All' ? 'selected' : ''} onClick={() => setFilter('All')}>All notifications</button><button className={filter === 'Unread' ? 'selected' : ''} onClick={() => setFilter('Unread')}>Unread</button></div><span>{notices.length} displayed</span></div>
    <section className="notification-list">{notices.map((notice) => <article className={`notification-card ${notice.read ? 'is-read' : ''}`} key={notice.id}><div className={`notification-severity ${notice.severity.toLowerCase()}`}><AlertCircle size={17} /></div><div className="notification-body"><div className="notification-title-row"><h3>{notice.title}</h3>{!notice.read && <span className="unread-label">UNREAD</span>}</div><p>{notice.description}</p><div className="notification-meta"><SeverityBadge value={notice.severity} /><span><Clock3 size={12} />{timeAgo(notice.createdAt)}</span><span>{notice.id}</span></div></div><div className="notification-actions">{notice.findingId && <Button variant="quiet" onClick={() => onOpenFinding(notice.findingId!)}>View finding <ArrowUpRight size={13} /></Button>}{!notice.read && <button className="icon-button" onClick={() => onRead(notice.id)} aria-label="Mark notification as read"><Check size={15} /></button>}</div></article>)}{notices.length === 0 && <div className="empty-panel">No notifications in this view.</div>}</section>
    <div className="disclaimer-line"><AlertCircle size={14} /> Demo notifications are stored locally. Email delivery is not configured.</div>
  </>;
}

function ReportsPage({ reports, findings, onExport }: { reports: Report[]; findings: Finding[]; onExport: () => void }) {
  return <>
    <PageHeading eyebrow="REPORTING" title="Reports" description="Generate and review redacted exports from the current workspace." action={<Button variant="primary" onClick={onExport}><FileDown size={15} /> Generate CSV</Button>} />
    <div className="report-summary"><MetricCard label="Available findings" value={String(findings.length).padStart(2, '0')} note="Sample records in workspace" icon={FileSearch} tone="blue" /><MetricCard label="Generated reports" value={String(reports.length).padStart(2, '0')} note="Stored in this browser session" icon={FileCheck2} tone="green" /></div>
    <section className="panel report-panel"><div className="section-heading"><div><div className="panel-kicker">EXPORT HISTORY</div><h2>Generated reports</h2><p>Exports are created locally and are not uploaded.</p></div></div><div className="table-scroll"><table><thead><tr><th>REPORT</th><th>FILTER SCOPE</th><th>RECORDS</th><th>CREATED</th><th>FORMAT</th></tr></thead><tbody>{reports.map((report) => <tr key={report.id}><td><div className="asset-table-name"><strong>{report.name}</strong><small>{report.id}</small></div></td><td>{report.range}</td><td>{report.rowCount}</td><td>{formatDate(report.createdAt)}</td><td><span className="format-label">CSV</span></td></tr>)}</tbody></table>{reports.length === 0 && <div className="empty-panel">No reports generated yet. Generate a CSV to create the first entry.</div>}</div></section>
    <section className="panel report-safety"><div className="safety-icon"><ShieldCheck size={19} /></div><div><strong>Export safety controls</strong><p>Only redacted finding metadata is exported. Cells are quoted and formula-leading characters are neutralized to reduce spreadsheet formula-injection risk. No password, token, hash or raw scanner evidence field exists in the export schema.</p></div></section>
  </>;
}

function SettingsPage({ settings, setSettings, onReset }: { settings: { compact: boolean; emailAlerts: boolean; criticalOnly: boolean; retentionDays: number }; setSettings: (value: (previous: typeof settings) => typeof settings) => void; onReset: () => void }) {
  return <>
    <PageHeading eyebrow="WORKSPACE CONFIGURATION" title="Settings" description="Manage preview preferences and review the production security configuration requirements." />
    <div className="settings-grid"><section className="panel settings-panel"><div className="panel-kicker">DISPLAY PREFERENCES</div><h2>Workspace appearance</h2><SettingToggle title="Compact density" description="Reduce row and panel spacing for larger data tables." value={settings.compact} onChange={(value) => setSettings((previous) => ({ ...previous, compact: value }))} /><div className="settings-divider" /><div className="setting-row"><div><strong>Motion accessibility</strong><p>System reduced-motion preferences are respected automatically.</p></div><span className="setting-status">System controlled</span></div></section><section className="panel settings-panel"><div className="panel-kicker">ALERT PREFERENCES</div><h2>Notification rules</h2><SettingToggle title="Email alert preference" description="Preview preference only. No email provider is connected." value={settings.emailAlerts} onChange={(value) => setSettings((previous) => ({ ...previous, emailAlerts: value }))} /><div className="settings-divider" /><SettingToggle title="Critical findings only" description="Limit future notification delivery to critical findings." value={settings.criticalOnly} onChange={(value) => setSettings((previous) => ({ ...previous, criticalOnly: value }))} /><div className="settings-divider" /><div className="setting-row"><div><strong>Retention preference</strong><p>Target retention policy for a future backend implementation.</p></div><select value={settings.retentionDays} onChange={(event) => setSettings((previous) => ({ ...previous, retentionDays: Number(event.target.value) }))}><option value={30}>30 days</option><option value={90}>90 days</option><option value={180}>180 days</option></select></div></section><section className="panel settings-panel full-span"><div className="panel-kicker">PRODUCTION READINESS</div><h2>Connections and security</h2><div className="connection-grid"><ConnectionRow icon={FolderGit2} name="GitHub App" state="Not connected" description="Repository permissions and installation verification." /><ConnectionRow icon={Fingerprint} name="Breach intelligence" state="Not connected" description="Server-side HIBP subscription and API configuration." /><ConnectionRow icon={ShieldCheck} name="Authentication" state="Not configured" description="OIDC, organization roles and verified user sessions." /><ConnectionRow icon={Mail} name="Email delivery" state="Not connected" description="Verified sender domain and notification provider." /></div><div className="danger-zone"><div><strong>Reset local preview data</strong><p>Remove demo findings, assets, reports and preferences from this browser.</p></div><Button variant="danger" onClick={onReset}><RefreshCw size={14} /> Reset preview</Button></div></section></div>
  </>;
}
function SettingToggle({ title, description, value, onChange }: { title: string; description: string; value: boolean; onChange: (value: boolean) => void }) { return <div className="setting-row"><div><strong>{title}</strong><p>{description}</p></div><button className={`toggle ${value ? 'on' : ''}`} type="button" role="switch" aria-label={title} aria-checked={value} onClick={() => onChange(!value)}><i /></button></div>; }
function ConnectionRow({ icon: Icon, name, state, description }: { icon: LucideIcon; name: string; state: string; description: string }) { return <div className="connection-row"><span className="connection-icon"><Icon size={17} /></span><div><strong>{name}</strong><p>{description}</p><span>{state}</span></div></div>; }

function useDialogAccessibility<T extends HTMLElement>(onClose: () => void) {
  const dialogRef = useRef<T | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const getFocusable = () => Array.from(dialog.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    )).filter((element) => element.getAttribute('aria-hidden') !== 'true');
    const focusables = getFocusable();
    (focusables[0] ?? dialog).focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeRef.current();
        return;
      }
      if (event.key !== 'Tab') return;
      const items = getFocusable();
      if (items.length === 0) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      previouslyFocused?.focus();
    };
  }, []);
  return dialogRef;
}

function AssetModal({ kind, setKind, value, setValue, owner, setOwner, country, setCountry, region, setRegion, authorized, setAuthorized, onClose, onSubmit }: { kind: Asset['kind']; setKind: (value: Asset['kind']) => void; value: string; setValue: (value: string) => void; owner: string; setOwner: (value: string) => void; country: string; setCountry: (value: string) => void; region: string; setRegion: (value: string) => void; authorized: boolean; setAuthorized: (value: boolean) => void; onClose: () => void; onSubmit: () => void }) {
  const valid = kind === 'GitHub repository' ? isValidRepositoryUrl(value) : isValidOrganizationDomain(value);
  const dialogRef = useDialogAccessibility<HTMLDivElement>(onClose);
  return <motion.div className="modal-backdrop" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}><motion.div ref={dialogRef} tabIndex={-1} className="modal" role="dialog" aria-modal="true" aria-labelledby="asset-modal-title" initial={{ opacity: 0, y: 12, scale: 0.985 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: 8 }} transition={{ duration: 0.18 }}><div className="modal-header"><div className="modal-icon">{kind === 'GitHub repository' ? <FolderGit2 size={19} /> : <Globe2 size={19} />}</div><button className="icon-button" onClick={onClose} aria-label="Close dialog"><X size={17} /></button></div><div className="panel-kicker">NEW AUTHORIZED ASSET</div><h2 id="asset-modal-title">Register an asset</h2><p>Registration does not start a scan. Ownership must be verified by the connected backend before any production scan can run.</p><label className="field-label">Asset type<select value={kind} onChange={(event) => { setKind(event.target.value as Asset['kind']); setValue(''); }}><option>GitHub repository</option><option>Organization domain</option></select></label><label className="field-label">{kind === 'GitHub repository' ? 'Repository URL' : 'Organization domain'}<input value={value} onChange={(event) => setValue(event.target.value)} placeholder={kind === 'GitHub repository' ? 'https://github.com/your-org/repository' : 'your-organization.com'} /></label>{value && <div className={`validation-hint ${valid ? 'valid' : 'invalid'}`}>{valid ? <CheckCircle2 size={13} /> : <AlertCircle size={13} />}{valid ? 'Format looks valid. Server-side ownership verification is still required.' : kind === 'GitHub repository' ? 'Enter a valid HTTPS GitHub repository URL.' : 'Enter a valid organization-owned DNS domain.'}</div>}<label className="field-label">Asset owner / organization<input value={owner} onChange={(event) => setOwner(event.target.value)} maxLength={120} placeholder="Registered organization name" /></label><div className="form-grid"><label className="field-label">Country<select value={country} onChange={(event) => setCountry(event.target.value)}>{countries.map((name) => <option key={name}>{name}</option>)}</select></label><label className="field-label">Region<select value={region} onChange={(event) => setRegion(event.target.value)}>{(countryRegions[country] ?? []).map((name) => <option key={name}>{name}</option>)}</select></label></div><label className="consent-row"><input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} /><span>I own this asset or have explicit written authorization from its owner to assess it.</span></label><div className="authorization-note"><ShieldCheck size={16} /><span>This registration is stored only in your browser preview. No external service is contacted.</span></div><div className="modal-actions"><Button onClick={onClose}>Cancel</Button><Button variant="primary" onClick={onSubmit} disabled={!valid || !isValidOwnerName(owner) || !authorized}>Register asset <ArrowRight size={14} /></Button></div></motion.div></motion.div>;
}

function FindingDrawer({ finding, onClose, onRemediate }: { finding: Finding; onClose: () => void; onRemediate: () => void }) {
  const dialogRef = useDialogAccessibility<HTMLElement>(onClose);
  return <motion.div className="detail-backdrop" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}><motion.aside ref={dialogRef} tabIndex={-1} className="detail-drawer" role="dialog" aria-modal="true" aria-labelledby="finding-drawer-title" initial={{ x: 430 }} animate={{ x: 0 }} exit={{ x: 430 }} transition={{ type: 'spring', damping: 30, stiffness: 280 }}><div className="detail-top"><span className="panel-kicker">FINDING DETAIL</span><button className="icon-button" onClick={onClose} aria-label="Close finding details"><X size={17} /></button></div><span className="finding-id">{finding.id}</span><h2 id="finding-drawer-title">{finding.category}</h2><p className="detail-description">{finding.exposure}</p><div className="detail-badges"><SeverityBadge value={finding.severity} /><StatusPill value={finding.status} /></div><DetailField label="ASSET IDENTIFIER" value={finding.asset} /><DetailField label="ORGANIZATION" value={finding.owner} /><DetailField label="SOURCE" value={finding.source} /><DetailField label="LOCATION" value={`${finding.region}, ${finding.country}`} /><DetailField label="FIRST DETECTED" value={formatDate(finding.detectedAt)} />{finding.incidentDataClasses.length > 0 && <><DetailField label="REPORTED INCIDENT DATA CLASSES" value={finding.incidentDataClasses.join(', ')} /><p className="drawer-footnote">These are categories reported for the breach incident. A ‘Passwords’ category does not reveal a password or establish that this account’s current password matches exposed data.</p></>}<div className="detail-warning"><ShieldCheck size={17} /><div><strong>Evidence is redacted</strong><p>Raw credentials, passwords and token values are never displayed, logged or exported. Review the source asset through an authorized owner account.</p></div></div><Button variant="primary" onClick={onRemediate} disabled={finding.status === 'Remediated'}><CheckCircle2 size={15} /> {finding.status === 'Remediated' ? 'Already remediated' : 'Mark as remediated (demo)'}</Button><p className="drawer-footnote">This action updates the local demonstration record only.</p></motion.aside></motion.div>;
}
function DetailField({ label, value }: { label: string; value: string }) { return <div className="detail-section"><span>{label}</span><strong>{value}</strong></div>; }

export default App;
