using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace SnortFortressViewer
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            string dumpPath = null;
            string smokePath = null;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--dump" && i + 1 < args.Length) { dumpPath = args[i + 1]; i++; }
                else if (args[i] == "--smoke" && i + 1 < args.Length) { smokePath = args[i + 1]; i++; }
            }
            if (dumpPath != null)
            {
                Snapshot snap = SnortData.Load();
                File.WriteAllText(dumpPath, SnortData.BuildReport(snap), new UTF8Encoding(false));
                return 0;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm(smokePath));
            return 0;
        }
    }

    public sealed class RuleInfo
    {
        public int Sid;
        public string Msg = "";
        public string Proto = "";
        public string Clase = "";
        public string Prioridad = "";
        public string Raw = "";
    }

    public sealed class FilterInfo
    {
        public int Sid;
        public string Tipo = "";
        public string Track = "";
        public string Msg = "";
        public string Raw = "";
        public int Count;
        public int Seconds;
    }

    public sealed class AlertInfo
    {
        public DateTime When;
        public int Sid;
        public int Rev;
        public int Priority;
        public string Proto = "";
        public string Src = "";
        public string Dst = "";
        public string Msg = "";
        public string Clase = "";
        public string Raw = "";
    }

    public sealed class Snapshot
    {
        public DateTime UpdatedAt;
        public string SnortDir = "";
        public string Mode = "";
        public string ServiceSnort = "";
        public string ServiceNpcap = "";
        public string ServiceAd = "";
        public string ProcSnort = "";
        public string SnortVersion = "";
        public string TaskNotify = "";
        public string TaskRotate = "";
        public string TaskHealth = "";
        public string TaskWatchdog = "";
        public List<RuleInfo> Rules = new List<RuleInfo>();
        public List<FilterInfo> Filters = new List<FilterInfo>();
        public List<AlertInfo> Alerts = new List<AlertInfo>();
        public Dictionary<int, int> SidCounts = new Dictionary<int, int>();
        public Dictionary<int, string> SidMsgs = new Dictionary<int, string>();
        public Dictionary<string, string> ConfVars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public int Alerts24h;
        public long AlertFileSize;
        public DateTime? AlertFileModified;
        public DateTime? ConfModified;
        public DateTime? RulesModified;
        public DateTime? ThresholdModified;
        public string HealthTail = "";
        public string NotifyTail = "";
        public List<string> Errors = new List<string>();
    }

    public static class SnortData
    {
        public static string SnortDir
        {
            get
            {
                string env = Environment.GetEnvironmentVariable("SNORT_FORTRESS_DIR");
                return string.IsNullOrEmpty(env) ? @"C:\Snort" : env;
            }
        }

        public static string AlertFile { get { return Path.Combine(SnortDir, @"log\alert.ids"); } }
        public static string RulesFile { get { return Path.Combine(SnortDir, @"rules\local.rules"); } }
        public static string ThresholdFile { get { return Path.Combine(SnortDir, @"etc\threshold.conf"); } }
        public static string ConfFile { get { return Path.Combine(SnortDir, @"etc\snort.conf"); } }
        public static string SnortExe { get { return Path.Combine(SnortDir, @"bin\snort.exe"); } }
        public static string ManagerCmd { get { return Path.Combine(SnortDir, "GESTOR_SNORT.cmd"); } }
        public static string CheckCmd { get { return Path.Combine(SnortDir, "COMPROBAR_SNORT.cmd"); } }
        public static string HealthLog { get { return Path.Combine(SnortDir, @"log\snort-health.log"); } }
        public static string NotifyLog { get { return Path.Combine(SnortDir, @"log\notify\snort-notify.log"); } }

        private static readonly Regex RxAlert = new Regex(
            @"^(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+(.*?)\s+\[\*\*\]\s+(?:\[Classification:\s*(.*?)\]\s*)?\[Priority:\s*(\d+)\]\s+\{([^}]*)\}\s+(.+?)\s+->\s+(.+)$",
            RegexOptions.Compiled);
        private static readonly Regex RxTs = new Regex(@"^(\d{2})/(\d{2})-(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?$", RegexOptions.Compiled);
        private static readonly Regex RxRuleStart = new Regex(@"^\s*(alert|pass|drop|log|activate|dynamic)\s+(\w+)", RegexOptions.Compiled);
        private static readonly Regex RxRuleMsg = new Regex("msg\\s*:\\s*\"([^\"]*)\"", RegexOptions.Compiled);
        private static readonly Regex RxSid = new Regex(@"\bsid\s*:\s*(\d+)\s*;", RegexOptions.Compiled);
        private static readonly Regex RxClasstype = new Regex(@"\bclasstype\s*:\s*([^;]+);", RegexOptions.Compiled);
        private static readonly Regex RxPriority = new Regex(@"\bpriority\s*:\s*(\d+)\s*;", RegexOptions.Compiled);
        private static readonly Regex RxFilter = new Regex(
            @"event_filter\s+gen_id\s+(\d+)\s*,\s*sig_id\s+(\d+)\s*,\s*type\s+(\w+)\s*,\s*track\s+(\w+)\s*,\s*count\s+(\d+)\s*,\s*seconds\s+(\d+)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex RxVar = new Regex(@"^\s*(?:ipvar|var)\s+(\w+)\s+(.+?)\s*$", RegexOptions.Compiled);

        private static string _cachedVersionPath = null;
        private static string _cachedVersion = null;

        public static Snapshot Load()
        {
            Snapshot s = new Snapshot();
            s.UpdatedAt = DateTime.Now;
            s.SnortDir = SnortDir;
            try
            {
                bool fortress = File.Exists(@"C:\AdGuardHome\watchdog.ps1") || ServiceExists("AdGuardHome");
                s.Mode = fortress ? "Conjunto con The Fortress" : "Autonomo (solo Snort)";
            }
            catch { s.Mode = "Autonomo (solo Snort)"; }

            try { s.ServiceSnort = GetServiceState("SnortIDS"); } catch (Exception ex) { s.Errors.Add("SnortIDS: " + ex.Message); }
            try { s.ServiceNpcap = GetServiceState("npcap"); } catch (Exception ex) { s.Errors.Add("npcap: " + ex.Message); }
            try { s.ServiceAd = GetServiceState("AdGuardHome"); } catch (Exception ex) { s.Errors.Add("AdGuardHome: " + ex.Message); }

            try
            {
                Process[] procs = Process.GetProcessesByName("snort");
                if (procs.Length == 0) s.ProcSnort = "No activo";
                else s.ProcSnort = "PID " + string.Join(",", procs.Select(p => p.Id.ToString()).ToArray());
                foreach (Process p in procs) { try { p.Dispose(); } catch { } }
            }
            catch { s.ProcSnort = "No disponible"; }

            try { s.SnortVersion = GetSnortVersion(SnortExe); } catch { s.SnortVersion = "No disponible"; }

            try { s.TaskNotify = NormalizeTask(QueryTask("Snort_Notify_Watcher")); } catch { s.TaskNotify = "No disponible"; }
            try { s.TaskRotate = NormalizeTask(QueryTask("Snort_LogRotate")); } catch { s.TaskRotate = "No disponible"; }
            try { s.TaskHealth = NormalizeTask(QueryTask("Snort_Health")); } catch { s.TaskHealth = "No disponible"; }
            try { s.TaskWatchdog = NormalizeTask(QueryTask("AdGuardHome_Fortress_Watchdog")); } catch { s.TaskWatchdog = "No disponible"; }

            LoadConf(s);
            LoadRules(s);
            LoadFilters(s);
            LoadAlerts(s);
            s.HealthTail = TailText(HealthLog, 14);
            s.NotifyTail = TailText(NotifyLog, 16);
            return s;
        }

        private static bool ServiceExists(string name)
        {
            string st = GetServiceState(name);
            return st != "No instalado" && st != "No disponible";
        }

        public static string GetServiceState(string name)
        {
            try
            {
                using (ServiceController sc = new ServiceController(name))
                {
                    ServiceControllerStatus st = sc.Status;
                    return st == ServiceControllerStatus.Running ? "Running" : st.ToString();
                }
            }
            catch (InvalidOperationException) { return "No instalado"; }
            catch (Exception) { return "No disponible"; }
        }

        private static string NormalizeTask(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "No registrada";
            if (raw.Equals("Running", StringComparison.OrdinalIgnoreCase) || raw.IndexOf("ejecuci", StringComparison.OrdinalIgnoreCase) >= 0) return "Running";
            if (raw.Equals("Ready", StringComparison.OrdinalIgnoreCase) || raw.IndexOf("listo", StringComparison.OrdinalIgnoreCase) >= 0) return "Ready";
            if (raw.Equals("Disabled", StringComparison.OrdinalIgnoreCase) || raw.IndexOf("deshabilit", StringComparison.OrdinalIgnoreCase) >= 0) return "Disabled";
            return raw;
        }

        private static string QueryTask(string name)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("schtasks.exe", "/Query /TN \"" + name + "\" /FO CSV /NH");
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                using (Process p = Process.Start(psi))
                {
                    string outp = p.StandardOutput.ReadToEnd();
                    p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(4000)) { try { p.Kill(); } catch { } return "No disponible"; }
                    if (p.ExitCode != 0 || string.IsNullOrEmpty(outp)) return "No registrada";
                    string line = outp.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                    if (line == null) return "No registrada";
                    List<string> parts = SplitCsv(line);
                    if (parts.Count >= 3) return parts[2].Trim();
                    return line.Trim();
                }
            }
            catch { return "No disponible"; }
        }

        private static List<string> SplitCsv(string line)
        {
            List<string> res = new List<string>();
            StringBuilder sb = new StringBuilder();
            bool inQ = false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c == '"')
                {
                    if (inQ && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                    else inQ = !inQ;
                }
                else if (c == ',' && !inQ) { res.Add(sb.ToString()); sb.Length = 0; }
                else sb.Append(c);
            }
            res.Add(sb.ToString());
            return res;
        }

        private static string GetSnortVersion(string exe)
        {
            if (!File.Exists(exe)) return "No encontrado";
            if (_cachedVersionPath == exe && _cachedVersion != null) return _cachedVersion;
            string result = "No disponible";
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(exe, "-V");
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                psi.WorkingDirectory = Path.GetDirectoryName(exe);
                using (Process p = Process.Start(psi))
                {
                    string o1 = p.StandardOutput.ReadToEnd();
                    string o2 = p.StandardError.ReadToEnd();
                    p.WaitForExit(4000);
                    string all = o1 + "\n" + o2;
                    Match m = Regex.Match(all, @"Version\s+([^\r\n]+)", RegexOptions.IgnoreCase);
                    result = m.Success ? m.Groups[1].Value.Trim() : "snort.exe presente";
                }
            }
            catch { result = "No disponible"; }
            _cachedVersionPath = exe;
            _cachedVersion = result;
            return result;
        }

        public static List<string> ReadLinesShared(string path)
        {
            List<string> lines = new List<string>();
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (StreamReader sr = new StreamReader(fs, Encoding.UTF8, true))
            {
                string l;
                while ((l = sr.ReadLine()) != null) { if (l.Length > 0) lines.Add(l); }
            }
            return lines;
        }

        private static string TailText(string path, int count)
        {
            try
            {
                if (!File.Exists(path)) return "(sin datos)";
                List<string> lines = ReadLinesShared(path);
                if (lines.Count == 0) return "(vacio)";
                return string.Join("\r\n", lines.Skip(Math.Max(0, lines.Count - count)).ToArray());
            }
            catch (Exception ex) { return "(no disponible: " + ex.Message + ")"; }
        }

        private static void LoadConf(Snapshot s)
        {
            try
            {
                if (File.Exists(ConfFile))
                {
                    s.ConfModified = File.GetLastWriteTime(ConfFile);
                    foreach (string line in ReadLinesShared(ConfFile))
                    {
                        if (line.TrimStart().StartsWith("#")) continue;
                        Match m = RxVar.Match(line);
                        if (m.Success) s.ConfVars[m.Groups[1].Value] = m.Groups[2].Value.Trim();
                    }
                }
                if (File.Exists(RulesFile)) s.RulesModified = File.GetLastWriteTime(RulesFile);
                if (File.Exists(ThresholdFile)) s.ThresholdModified = File.GetLastWriteTime(ThresholdFile);
            }
            catch (Exception ex) { s.Errors.Add("snort.conf: " + ex.Message); }
        }

        private static void LoadRules(Snapshot s)
        {
            try
            {
                if (!File.Exists(RulesFile)) return;
                foreach (string line in ReadLinesShared(RulesFile))
                {
                    string t = line.Trim();
                    if (t.Length == 0 || t.StartsWith("#")) continue;
                    Match start = RxRuleStart.Match(t);
                    if (!start.Success) continue;
                    Match sid = RxSid.Match(t);
                    if (!sid.Success) continue;
                    RuleInfo r = new RuleInfo();
                    r.Raw = t;
                    r.Proto = start.Groups[2].Value;
                    int sidVal;
                    if (!int.TryParse(sid.Groups[1].Value, out sidVal)) continue;
                    r.Sid = sidVal;
                    Match msg = RxRuleMsg.Match(t);
                    if (msg.Success) r.Msg = msg.Groups[1].Value;
                    Match cl = RxClasstype.Match(t);
                    if (cl.Success) r.Clase = cl.Groups[1].Value.Trim();
                    Match pr = RxPriority.Match(t);
                    r.Prioridad = pr.Success ? pr.Groups[1].Value : "-";
                    s.Rules.Add(r);
                    s.SidMsgs[r.Sid] = r.Msg;
                }
            }
            catch (Exception ex) { s.Errors.Add("local.rules: " + ex.Message); }
        }

        private static void LoadFilters(Snapshot s)
        {
            try
            {
                if (!File.Exists(ThresholdFile)) return;
                foreach (string line in ReadLinesShared(ThresholdFile))
                {
                    string t = line.Trim();
                    if (t.Length == 0 || t.StartsWith("#")) continue;
                    Match m = RxFilter.Match(t);
                    if (!m.Success) continue;
                    FilterInfo f = new FilterInfo();
                    f.Raw = t;
                    f.Sid = int.Parse(m.Groups[2].Value);
                    f.Tipo = m.Groups[3].Value;
                    f.Track = m.Groups[4].Value;
                    f.Count = int.Parse(m.Groups[5].Value);
                    f.Seconds = int.Parse(m.Groups[6].Value);
                    s.Filters.Add(f);
                }
            }
            catch (Exception ex) { s.Errors.Add("threshold.conf: " + ex.Message); }
        }

        private static void LoadAlerts(Snapshot s)
        {
            try
            {
                if (!File.Exists(AlertFile)) return;
                FileInfo fi = new FileInfo(AlertFile);
                s.AlertFileSize = fi.Length;
                s.AlertFileModified = fi.LastWriteTime;
                DateTime now = DateTime.Now;
                DateTime cutoff = now.AddHours(-24);
                foreach (string line in ReadLinesShared(AlertFile))
                {
                    AlertInfo a = ParseAlert(line, now);
                    if (a == null) continue;
                    s.Alerts.Add(a);
                    if (a.When >= cutoff) s.Alerts24h++;
                    int c;
                    s.SidCounts.TryGetValue(a.Sid, out c);
                    s.SidCounts[a.Sid] = c + 1;
                    if (!s.SidMsgs.ContainsKey(a.Sid) && !string.IsNullOrEmpty(a.Msg)) s.SidMsgs[a.Sid] = a.Msg;
                }
                foreach (RuleInfo r in s.Rules)
                {
                    if (!s.SidMsgs.ContainsKey(r.Sid)) s.SidMsgs[r.Sid] = r.Msg;
                }
                foreach (FilterInfo f in s.Filters)
                {
                    string msg;
                    f.Msg = s.SidMsgs.TryGetValue(f.Sid, out msg) ? msg : "";
                }
            }
            catch (Exception ex) { s.Errors.Add("alert.ids: " + ex.Message); }
        }

        private static AlertInfo ParseAlert(string line, DateTime now)
        {
            try
            {
                Match m = RxAlert.Match(line.Trim());
                if (!m.Success) return null;
                Match t = RxTs.Match(m.Groups[1].Value);
                if (!t.Success) return null;
                int mo = int.Parse(t.Groups[1].Value);
                int da = int.Parse(t.Groups[2].Value);
                int hh = int.Parse(t.Groups[3].Value);
                int mi = int.Parse(t.Groups[4].Value);
                int ss = int.Parse(t.Groups[5].Value);
                int ms = 0;
                if (t.Groups[6].Success)
                {
                    string frac = t.Groups[6].Value;
                    if (frac.Length > 3) frac = frac.Substring(0, 3);
                    else frac = frac.PadRight(3, '0');
                    ms = int.Parse(frac);
                }
                DateTime dt;
                int yr = now.Year;
                try { dt = new DateTime(yr, mo, da, hh, mi, ss, ms); }
                catch { dt = now; }
                if (dt > now.AddDays(1))
                {
                    try { dt = new DateTime(yr - 1, mo, da, hh, mi, ss, ms); } catch { }
                }
                AlertInfo a = new AlertInfo();
                a.When = dt;
                a.Raw = line.Trim();
                a.Sid = int.Parse(m.Groups[3].Value);
                a.Rev = int.Parse(m.Groups[4].Value);
                a.Msg = m.Groups[5].Value.Trim();
                a.Clase = m.Groups[6].Success ? m.Groups[6].Value.Trim() : "";
                a.Priority = int.Parse(m.Groups[7].Value);
                a.Proto = m.Groups[8].Value.Trim();
                a.Src = m.Groups[9].Value.Trim();
                a.Dst = m.Groups[10].Value.Trim();
                return a;
            }
            catch { return null; }
        }

        public static string GetVar(Snapshot s, string name)
        {
            string v;
            if (s.ConfVars.TryGetValue(name, out v) && !string.IsNullOrEmpty(v)) return v;
            return "(no definido)";
        }

        public static string FormatSize(long bytes)
        {
            if (bytes >= 1048576) return (bytes / 1048576.0).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + " MB";
            if (bytes >= 1024) return (bytes / 1024.0).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + " KB";
            return bytes + " B";
        }

        public static string FormatDate(DateTime? dt)
        {
            return dt.HasValue ? dt.Value.ToString("dd/MM/yyyy HH:mm:ss") : "-";
        }

        public static string TopSidsLine(Snapshot s)
        {
            List<string> parts = new List<string>();
            foreach (var kv in s.SidCounts.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key).Take(5))
            {
                parts.Add(kv.Key + " x" + kv.Value);
            }
            return parts.Count == 0 ? "(sin alertas)" : string.Join(", ", parts.ToArray());
        }

        public static string SummaryLine(Snapshot s)
        {
            if (s == null) return "sin datos";
            return "mode=" + s.Mode + "; service=" + s.ServiceSnort + "; rules=" + s.Rules.Count + "; filters=" + s.Filters.Count + "; alerts=" + s.Alerts.Count + "; alerts24h=" + s.Alerts24h + "; top=" + TopSidsLine(s);
        }

        public static string BuildReport(Snapshot s)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("SNORT FORTRESS - VISOR COMPLETO (informe de comprobacion)");
            sb.AppendLine("Generado: " + s.UpdatedAt.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendLine("Modo: " + s.Mode);
            sb.AppendLine("Ruta: " + s.SnortDir);
            sb.AppendLine("Servicio SnortIDS: " + s.ServiceSnort);
            sb.AppendLine("Servicio npcap: " + s.ServiceNpcap);
            sb.AppendLine("Servicio AdGuardHome: " + s.ServiceAd);
            sb.AppendLine("Proceso snort.exe: " + s.ProcSnort);
            sb.AppendLine("Version Snort: " + s.SnortVersion);
            sb.AppendLine("Tarea Snort_Notify_Watcher: " + s.TaskNotify);
            sb.AppendLine("Tarea Snort_LogRotate: " + s.TaskRotate);
            sb.AppendLine("Tarea Snort_Health: " + s.TaskHealth);
            sb.AppendLine("HOME_NET: " + GetVar(s, "HOME_NET"));
            sb.AppendLine("LOCAL_IP: " + GetVar(s, "LOCAL_IP"));
            sb.AppendLine("GATEWAY_IP: " + GetVar(s, "GATEWAY_IP"));
            sb.AppendLine("EXTERNAL_NET: " + GetVar(s, "EXTERNAL_NET"));
            sb.AppendLine("Reglas activas: " + s.Rules.Count);
            sb.AppendLine("Filtros event_filter: " + s.Filters.Count);
            sb.AppendLine("Alertas totales: " + s.Alerts.Count + " | ultimas 24h: " + s.Alerts24h);
            sb.AppendLine("Tamano alert.ids: " + FormatSize(s.AlertFileSize) + " | modificado: " + FormatDate(s.AlertFileModified));
            sb.AppendLine("Top SID: " + TopSidsLine(s));
            if (s.Alerts.Count > 0)
            {
                AlertInfo last = s.Alerts[s.Alerts.Count - 1];
                sb.AppendLine("Ultima alerta: " + last.When.ToString("dd/MM/yyyy HH:mm:ss") + " | SID " + last.Sid + " | " + last.Proto + " | " + last.Src + " -> " + last.Dst + " | " + last.Msg);
            }
            sb.AppendLine();
            sb.AppendLine("--- Ultimas 5 alertas ---");
            foreach (AlertInfo a in s.Alerts.Skip(Math.Max(0, s.Alerts.Count - 5)))
            {
                sb.AppendLine(a.When.ToString("dd/MM HH:mm:ss") + " | SID " + a.Sid + " | P" + a.Priority + " | " + a.Proto + " | " + a.Src + " -> " + a.Dst + " | " + a.Msg);
            }
            sb.AppendLine();
            sb.AppendLine("--- Primeras 10 reglas ---");
            foreach (RuleInfo r in s.Rules.Take(10))
            {
                sb.AppendLine("SID " + r.Sid + " | " + r.Proto + " | " + r.Clase + " | " + r.Msg);
            }
            sb.AppendLine();
            sb.AppendLine("--- Primeros 5 filtros ---");
            foreach (FilterInfo f in s.Filters.Take(5))
            {
                sb.AppendLine("SID " + f.Sid + " | tipo " + f.Tipo + " | track " + f.Track + " | count " + f.Count + " | seconds " + f.Seconds + " | " + f.Msg);
            }
            if (s.Errors.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("--- Avisos ---");
                foreach (string e in s.Errors) sb.AppendLine(e);
            }
            return sb.ToString();
        }
    }

    public sealed class DarkTabControl : TabControl
    {
        private readonly Font _bold;

        public DarkTabControl()
        {
            DrawMode = TabDrawMode.OwnerDrawFixed;
            SizeMode = TabSizeMode.Fixed;
            ItemSize = new Size(185, 34);
            Font = new Font("Segoe UI", 9.5f);
            _bold = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            BackColor = Color.FromArgb(10, 16, 28);
            Padding = new Point(14, 5);
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index < 0 || e.Index >= TabPages.Count) return;
            Rectangle rect = GetTabRect(e.Index);
            bool sel = (e.Index == SelectedIndex);
            using (SolidBrush b = new SolidBrush(sel ? Color.FromArgb(17, 28, 46) : Color.FromArgb(10, 16, 28)))
            {
                e.Graphics.FillRectangle(b, rect);
            }
            if (sel)
            {
                using (Pen p = new Pen(Color.FromArgb(34, 211, 238), 2))
                {
                    e.Graphics.DrawLine(p, rect.Left + 10, rect.Bottom - 2, rect.Right - 10, rect.Bottom - 2);
                }
            }
            TextRenderer.DrawText(e.Graphics, TabPages[e.Index].Text, _bold, rect,
                sel ? Color.FromArgb(34, 211, 238) : Color.FromArgb(148, 163, 184),
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _bold.Dispose();
            base.Dispose(disposing);
        }
    }

    public sealed class MainForm : Form
    {
        private static readonly Color CBg = Color.FromArgb(10, 16, 28);
        private static readonly Color CHeader = Color.FromArgb(14, 23, 41);
        private static readonly Color CToolbar = Color.FromArgb(17, 28, 46);
        private static readonly Color CPanel = Color.FromArgb(17, 28, 46);
        private static readonly Color CTxt = Color.FromArgb(229, 231, 235);
        private static readonly Color CMuted = Color.FromArgb(148, 163, 184);
        private static readonly Color CAccent = Color.FromArgb(34, 211, 238);
        private static readonly Color CGreen = Color.FromArgb(34, 197, 94);
        private static readonly Color CYellow = Color.FromArgb(250, 204, 21);
        private static readonly Color CRed = Color.FromArgb(248, 113, 113);
        private static readonly Color CInput = Color.FromArgb(15, 23, 42);

        private readonly string _smokeOut;
        private Snapshot _snap;
        private Timer _autoTimer;
        private Timer _smokeTimer;
        private bool _refreshingGrid;
        private DarkTabControl _tabs;
        private Label _lblMode;
        private Label _lblService;
        private ToolStripStatusLabel _lblUpdated;
        private Label _cardServiceVal;
        private Label _cardServiceSub;
        private Label _cardModeVal;
        private Label _cardModeSub;
        private Label _cardRulesVal;
        private Label _cardRulesSub;
        private Label _cardAlertsVal;
        private Label _cardAlertsSub;
        private Label _lblLastAlert;
        private Label _lblCount;
        private DataGridView _gridTop;
        private DataGridView _gridAlerts;
        private DataGridView _gridRules;
        private DataGridView _gridFilters;
        private DataGridView _gridSystem;
        private TextBox _txtSearch;
        private TextBox _txtRuleSearch;
        private TextBox _txtDetail;
        private TextBox _txtLogs;
        private ComboBox _cmbLimit;
        private CheckBox _chkAuto;

        public MainForm(string smokeOut)
        {
            _smokeOut = smokeOut;
            Text = "Snort Fortress - Visor completo";
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(1240, 820);
            MinimumSize = new Size(1020, 700);
            BackColor = CBg;
            ForeColor = CTxt;
            Font = new Font("Segoe UI", 9.5f);
            KeyPreview = true;
            BuildUi();
            KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.F5) { RefreshData(true); e.Handled = true; }
            };
            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (_autoTimer != null) _autoTimer.Stop();
            };
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            RefreshData(true);
            if (!string.IsNullOrEmpty(_smokeOut))
            {
                _smokeTimer = new Timer();
                _smokeTimer.Interval = 1500;
                _smokeTimer.Tick += delegate(object s, EventArgs args)
                {
                    _smokeTimer.Stop();
                    try { File.WriteAllText(_smokeOut, "SMOKE_OK " + SnortData.SummaryLine(_snap), new UTF8Encoding(false)); }
                    catch { }
                    Close();
                };
                _smokeTimer.Start();
            }
        }

        private static Label Lbl(string text, float size, bool bold, Color color)
        {
            Label l = new Label();
            l.Text = text;
            l.Font = new Font("Segoe UI", size, bold ? FontStyle.Bold : FontStyle.Regular);
            l.ForeColor = color;
            l.BackColor = Color.Transparent;
            l.AutoSize = true;
            return l;
        }

        private static Button MakeButton(string text, EventHandler onClick)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = false;
            b.Height = 30;
            b.Width = TextRenderer.MeasureText(text, new Font("Segoe UI", 9f)).Width + 28;
            b.FlatStyle = FlatStyle.Flat;
            b.BackColor = Color.FromArgb(27, 42, 68);
            b.ForeColor = CTxt;
            b.FlatAppearance.BorderColor = Color.FromArgb(45, 64, 95);
            b.FlatAppearance.MouseOverBackColor = Color.FromArgb(35, 53, 84);
            b.Margin = new Padding(0, 0, 8, 0);
            b.Cursor = Cursors.Hand;
            b.Click += onClick;
            return b;
        }

        private static void StyleGrid(DataGridView g)
        {
            g.BackgroundColor = CBg;
            g.BorderStyle = BorderStyle.None;
            g.EnableHeadersVisualStyles = false;
            g.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(23, 34, 56);
            g.ColumnHeadersDefaultCellStyle.ForeColor = Color.FromArgb(203, 213, 225);
            g.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 8.5f, FontStyle.Bold);
            g.ColumnHeadersDefaultCellStyle.SelectionBackColor = Color.FromArgb(23, 34, 56);
            g.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            g.ColumnHeadersHeight = 30;
            g.DefaultCellStyle.BackColor = Color.FromArgb(15, 23, 42);
            g.DefaultCellStyle.ForeColor = CTxt;
            g.DefaultCellStyle.SelectionBackColor = Color.FromArgb(30, 58, 95);
            g.DefaultCellStyle.SelectionForeColor = Color.White;
            g.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(17, 26, 44);
            g.GridColor = Color.FromArgb(30, 41, 59);
            g.RowHeadersVisible = false;
            g.AllowUserToAddRows = false;
            g.AllowUserToDeleteRows = false;
            g.AllowUserToResizeRows = false;
            g.ReadOnly = true;
            g.RowTemplate.Height = 26;
            g.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            g.MultiSelect = false;
            g.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            g.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        }

        private static void AddCol(DataGridView g, string name, string header, float weight)
        {
            DataGridViewTextBoxColumn c = new DataGridViewTextBoxColumn();
            c.Name = name;
            c.HeaderText = header;
            c.FillWeight = weight;
            c.SortMode = DataGridViewColumnSortMode.NotSortable;
            g.Columns.Add(c);
        }

        private TabPage MakeTab(string text)
        {
            TabPage tp = new TabPage(text);
            tp.BackColor = CBg;
            tp.ForeColor = CTxt;
            tp.UseVisualStyleBackColor = false;
            tp.Padding = new Padding(4);
            return tp;
        }

        private Panel MakeCard(string caption, out Label value, out Label sub, Color valueColor)
        {
            Panel p = new Panel();
            p.BackColor = CPanel;
            p.Dock = DockStyle.Fill;
            p.Margin = new Padding(4, 4, 4, 4);
            p.Paint += delegate(object s, PaintEventArgs e)
            {
                using (Pen pen = new Pen(Color.FromArgb(30, 45, 70)))
                {
                    e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
                }
            };
            Label c = Lbl(caption.ToUpperInvariant(), 8f, true, CMuted);
            c.Location = new Point(12, 9);
            value = Lbl("-", 16f, true, valueColor);
            value.Location = new Point(12, 30);
            sub = Lbl("-", 8.5f, false, CMuted);
            sub.Location = new Point(12, 74);
            p.Controls.Add(c);
            p.Controls.Add(value);
            p.Controls.Add(sub);
            return p;
        }

        private void BuildUi()
        {
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 4;
            root.BackColor = CBg;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 66));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 46));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 26));

            root.Controls.Add(BuildHeader(), 0, 0);
            root.Controls.Add(BuildToolbar(), 0, 1);

            _tabs = new DarkTabControl();
            _tabs.Dock = DockStyle.Fill;
            _tabs.TabPages.Add(BuildSummaryTab());
            _tabs.TabPages.Add(BuildAlertsTab());
            _tabs.TabPages.Add(BuildRulesTab());
            _tabs.TabPages.Add(BuildSystemTab());
            root.Controls.Add(_tabs, 0, 2);

            root.Controls.Add(BuildStatus(), 0, 3);
            Controls.Add(root);
        }

        private Control BuildHeader()
        {
            TableLayoutPanel header = new TableLayoutPanel();
            header.Dock = DockStyle.Fill;
            header.BackColor = CHeader;
            header.ColumnCount = 2;
            header.RowCount = 1;
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 380));
            header.Margin = new Padding(0);
            header.Padding = new Padding(0);

            Panel left = new Panel();
            left.Dock = DockStyle.Fill;
            left.BackColor = CHeader;
            Label title = Lbl("SNORT FORTRESS", 17f, true, CAccent);
            title.Location = new Point(18, 8);
            Label sub = Lbl("Visor completo de Snort IDS  |  Solo lectura", 9f, false, CMuted);
            sub.Location = new Point(20, 38);
            left.Controls.Add(title);
            left.Controls.Add(sub);

            Panel right = new Panel();
            right.Dock = DockStyle.Fill;
            right.BackColor = CHeader;
            _lblMode = new Label();
            _lblMode.AutoSize = false;
            _lblMode.Size = new Size(360, 24);
            _lblMode.Location = new Point(0, 9);
            _lblMode.TextAlign = ContentAlignment.MiddleRight;
            _lblMode.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            _lblMode.ForeColor = CAccent;
            _lblMode.BackColor = CHeader;
            _lblMode.Text = "MODO: -";
            _lblService = new Label();
            _lblService.AutoSize = false;
            _lblService.Size = new Size(360, 22);
            _lblService.Location = new Point(0, 35);
            _lblService.TextAlign = ContentAlignment.MiddleRight;
            _lblService.Font = new Font("Segoe UI", 8.5f);
            _lblService.ForeColor = CMuted;
            _lblService.BackColor = CHeader;
            _lblService.Text = "SnortIDS: -";
            right.Controls.Add(_lblMode);
            right.Controls.Add(_lblService);

            header.Controls.Add(left, 0, 0);
            header.Controls.Add(right, 1, 0);
            return header;
        }

        private Control BuildToolbar()
        {
            FlowLayoutPanel bar = new FlowLayoutPanel();
            bar.Dock = DockStyle.Fill;
            bar.BackColor = CToolbar;
            bar.Padding = new Padding(12, 8, 12, 6);
            bar.WrapContents = false;
            bar.FlowDirection = FlowDirection.LeftToRight;
            bar.Margin = new Padding(0);

            bar.Controls.Add(MakeButton("Actualizar (F5)", delegate(object s, EventArgs e) { RefreshData(true); }));
            bar.Controls.Add(MakeButton("Abrir logs", delegate(object s, EventArgs e) { OpenFolder(); }));
            bar.Controls.Add(MakeButton("Abrir alert.ids", delegate(object s, EventArgs e) { OpenAlertFile(); }));
            bar.Controls.Add(MakeButton("Abrir GESTOR_SNORT", delegate(object s, EventArgs e) { RunElevatedCmd(SnortData.ManagerCmd); }));
            bar.Controls.Add(MakeButton("COMPROBAR_SNORT", delegate(object s, EventArgs e) { RunElevatedCmd(SnortData.CheckCmd); }));

            _chkAuto = new CheckBox();
            _chkAuto.Text = "Auto 5 s";
            _chkAuto.AutoSize = true;
            _chkAuto.ForeColor = CTxt;
            _chkAuto.BackColor = Color.Transparent;
            _chkAuto.Margin = new Padding(10, 6, 0, 0);
            _autoTimer = new Timer();
            _autoTimer.Interval = 5000;
            _autoTimer.Tick += delegate(object s, EventArgs e) { RefreshData(false); };
            _chkAuto.CheckedChanged += delegate(object s, EventArgs e)
            {
                _autoTimer.Enabled = _chkAuto.Checked;
                if (_chkAuto.Checked) RefreshData(false);
            };
            bar.Controls.Add(_chkAuto);
            return bar;
        }

        private TabPage BuildSummaryTab()
        {
            TabPage tab = MakeTab("Resumen");
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.BackColor = CBg;
            root.ColumnCount = 1;
            root.RowCount = 4;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 114));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 30));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 26));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

            TableLayoutPanel cards = new TableLayoutPanel();
            cards.Dock = DockStyle.Fill;
            cards.BackColor = CBg;
            cards.ColumnCount = 4;
            cards.RowCount = 1;
            cards.Margin = new Padding(0);
            for (int i = 0; i < 4; i++) cards.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
            cards.Controls.Add(MakeCard("Servicio SnortIDS", out _cardServiceVal, out _cardServiceSub, CGreen), 0, 0);
            cards.Controls.Add(MakeCard("Modo de funcionamiento", out _cardModeVal, out _cardModeSub, CAccent), 1, 0);
            cards.Controls.Add(MakeCard("Reglas y filtros", out _cardRulesVal, out _cardRulesSub, CTxt), 2, 0);
            cards.Controls.Add(MakeCard("Alertas registradas", out _cardAlertsVal, out _cardAlertsSub, CYellow), 3, 0);

            Label lblTop = Lbl("SID MAS FRECUENTES", 8.5f, true, CMuted);
            lblTop.Dock = DockStyle.Fill;
            lblTop.TextAlign = ContentAlignment.BottomLeft;
            lblTop.Padding = new Padding(8, 0, 0, 4);

            _lblLastAlert = Lbl("Ultima alerta: -", 9f, false, CTxt);
            _lblLastAlert.Dock = DockStyle.Fill;
            _lblLastAlert.TextAlign = ContentAlignment.MiddleLeft;
            _lblLastAlert.Padding = new Padding(8, 0, 0, 0);
            _lblLastAlert.AutoEllipsis = true;

            _gridTop = new DataGridView();
            StyleGrid(_gridTop);
            _gridTop.Dock = DockStyle.Fill;
            AddCol(_gridTop, "sid", "SID", 70);
            AddCol(_gridTop, "msg", "Mensaje", 320);
            AddCol(_gridTop, "cnt", "Alertas", 70);
            AddCol(_gridTop, "last", "Ultima vez", 130);

            root.Controls.Add(cards, 0, 0);
            root.Controls.Add(lblTop, 0, 1);
            root.Controls.Add(_lblLastAlert, 0, 2);
            root.Controls.Add(_gridTop, 0, 3);
            tab.Controls.Add(root);
            return tab;
        }

        private TabPage BuildAlertsTab()
        {
            TabPage tab = MakeTab("Alertas");
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.BackColor = CBg;
            root.ColumnCount = 1;
            root.RowCount = 3;
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 96));

            FlowLayoutPanel filter = new FlowLayoutPanel();
            filter.Dock = DockStyle.Fill;
            filter.BackColor = CBg;
            filter.Padding = new Padding(4, 7, 0, 0);
            filter.WrapContents = false;

            Label l1 = Lbl("Buscar:", 9f, false, CMuted);
            l1.Margin = new Padding(0, 5, 4, 0);
            _txtSearch = new TextBox();
            _txtSearch.Width = 260;
            _txtSearch.BackColor = CInput;
            _txtSearch.ForeColor = CTxt;
            _txtSearch.BorderStyle = BorderStyle.FixedSingle;
            _txtSearch.Margin = new Padding(0, 1, 16, 0);
            _txtSearch.TextChanged += delegate(object s, EventArgs e) { RefreshAlertGrid(); };

            Label l2 = Lbl("Mostrar:", 9f, false, CMuted);
            l2.Margin = new Padding(0, 5, 4, 0);
            _cmbLimit = new ComboBox();
            _cmbLimit.DropDownStyle = ComboBoxStyle.DropDownList;
            _cmbLimit.Width = 150;
            _cmbLimit.BackColor = CInput;
            _cmbLimit.ForeColor = CTxt;
            _cmbLimit.FlatStyle = FlatStyle.Flat;
            _cmbLimit.Items.AddRange(new object[] { "Ultimas 200", "Ultimas 500", "Ultimas 1500", "Ultimas 5000" });
            _cmbLimit.SelectedIndex = 1;
            _cmbLimit.Margin = new Padding(0, 1, 16, 0);
            _cmbLimit.SelectedIndexChanged += delegate(object s, EventArgs e) { RefreshAlertGrid(); };

            Button btnExport = MakeButton("Exportar CSV", delegate(object s, EventArgs e) { ExportCsv(); });
            btnExport.Margin = new Padding(0, 0, 12, 0);

            _lblCount = Lbl("0 alertas", 9f, false, CMuted);
            _lblCount.Margin = new Padding(0, 6, 0, 0);

            filter.Controls.Add(l1);
            filter.Controls.Add(_txtSearch);
            filter.Controls.Add(l2);
            filter.Controls.Add(_cmbLimit);
            filter.Controls.Add(btnExport);
            filter.Controls.Add(_lblCount);

            _gridAlerts = new DataGridView();
            StyleGrid(_gridAlerts);
            _gridAlerts.Dock = DockStyle.Fill;
            AddCol(_gridAlerts, "hora", "Hora", 95);
            AddCol(_gridAlerts, "sid", "SID", 62);
            AddCol(_gridAlerts, "prio", "Prio", 42);
            AddCol(_gridAlerts, "proto", "Proto", 55);
            AddCol(_gridAlerts, "src", "Origen", 130);
            AddCol(_gridAlerts, "dst", "Destino", 130);
            AddCol(_gridAlerts, "msg", "Mensaje", 230);
            _gridAlerts.SelectionChanged += delegate(object s, EventArgs e) { UpdateAlertDetail(); };

            _txtDetail = new TextBox();
            _txtDetail.Dock = DockStyle.Fill;
            _txtDetail.Multiline = true;
            _txtDetail.ReadOnly = true;
            _txtDetail.ScrollBars = ScrollBars.Vertical;
            _txtDetail.BackColor = CInput;
            _txtDetail.ForeColor = Color.FromArgb(203, 213, 225);
            _txtDetail.BorderStyle = BorderStyle.FixedSingle;
            _txtDetail.Font = new Font("Consolas", 9f);
            _txtDetail.Margin = new Padding(2, 6, 2, 2);

            root.Controls.Add(filter, 0, 0);
            root.Controls.Add(_gridAlerts, 0, 1);
            root.Controls.Add(_txtDetail, 0, 2);
            tab.Controls.Add(root);
            return tab;
        }

        private TabPage BuildRulesTab()
        {
            TabPage tab = MakeTab("Reglas y filtros");
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.BackColor = CBg;
            root.ColumnCount = 1;
            root.RowCount = 2;
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 58));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 42));

            TableLayoutPanel top = new TableLayoutPanel();
            top.Dock = DockStyle.Fill;
            top.BackColor = CBg;
            top.ColumnCount = 1;
            top.RowCount = 2;
            top.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
            top.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            FlowLayoutPanel rf = new FlowLayoutPanel();
            rf.Dock = DockStyle.Fill;
            rf.BackColor = CBg;
            rf.Padding = new Padding(4, 6, 0, 0);
            rf.WrapContents = false;
            Label lr = Lbl("Buscar regla o filtro:", 9f, false, CMuted);
            lr.Margin = new Padding(0, 5, 6, 0);
            _txtRuleSearch = new TextBox();
            _txtRuleSearch.Width = 300;
            _txtRuleSearch.BackColor = CInput;
            _txtRuleSearch.ForeColor = CTxt;
            _txtRuleSearch.BorderStyle = BorderStyle.FixedSingle;
            _txtRuleSearch.Margin = new Padding(0, 1, 0, 0);
            _txtRuleSearch.TextChanged += delegate(object s, EventArgs e) { UpdateRulesGrid(); UpdateFiltersGrid(); };
            rf.Controls.Add(lr);
            rf.Controls.Add(_txtRuleSearch);

            _gridRules = new DataGridView();
            StyleGrid(_gridRules);
            _gridRules.Dock = DockStyle.Fill;
            AddCol(_gridRules, "sid", "SID", 62);
            AddCol(_gridRules, "proto", "Proto", 52);
            AddCol(_gridRules, "prio", "Prio", 45);
            AddCol(_gridRules, "clase", "Clase", 120);
            AddCol(_gridRules, "msg", "Mensaje", 290);

            top.Controls.Add(rf, 0, 0);
            top.Controls.Add(_gridRules, 0, 1);

            TableLayoutPanel bottom = new TableLayoutPanel();
            bottom.Dock = DockStyle.Fill;
            bottom.BackColor = CBg;
            bottom.ColumnCount = 1;
            bottom.RowCount = 2;
            bottom.RowStyles.Add(new RowStyle(SizeType.Absolute, 26));
            bottom.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            Label lf = Lbl("FILTROS ANTI-RUIDO (event_filter en threshold.conf)", 8.5f, true, CMuted);
            lf.Dock = DockStyle.Fill;
            lf.TextAlign = ContentAlignment.BottomLeft;
            lf.Padding = new Padding(6, 0, 0, 4);

            _gridFilters = new DataGridView();
            StyleGrid(_gridFilters);
            _gridFilters.Dock = DockStyle.Fill;
            AddCol(_gridFilters, "sid", "SID", 62);
            AddCol(_gridFilters, "msg", "Mensaje", 260);
            AddCol(_gridFilters, "tipo", "Tipo", 62);
            AddCol(_gridFilters, "track", "Track", 72);
            AddCol(_gridFilters, "cnt", "Max", 50);
            AddCol(_gridFilters, "sec", "Ventana (s)", 72);

            bottom.Controls.Add(lf, 0, 0);
            bottom.Controls.Add(_gridFilters, 0, 1);

            root.Controls.Add(top, 0, 0);
            root.Controls.Add(bottom, 0, 1);
            tab.Controls.Add(root);
            return tab;
        }

        private TabPage BuildSystemTab()
        {
            TabPage tab = MakeTab("Sistema");
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.BackColor = CBg;
            root.ColumnCount = 2;
            root.RowCount = 1;
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 55));
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45));

            _gridSystem = new DataGridView();
            StyleGrid(_gridSystem);
            _gridSystem.Dock = DockStyle.Fill;
            AddCol(_gridSystem, "prop", "Propiedad", 100);
            AddCol(_gridSystem, "val", "Valor", 170);
            _gridSystem.Margin = new Padding(0, 0, 6, 0);

            TableLayoutPanel right = new TableLayoutPanel();
            right.Dock = DockStyle.Fill;
            right.BackColor = CBg;
            right.ColumnCount = 1;
            right.RowCount = 2;
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 26));
            right.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            Label lt = Lbl("ULTIMOS EVENTOS (salud y notificaciones)", 8.5f, true, CMuted);
            lt.Dock = DockStyle.Fill;
            lt.TextAlign = ContentAlignment.BottomLeft;
            lt.Padding = new Padding(6, 0, 0, 4);

            _txtLogs = new TextBox();
            _txtLogs.Dock = DockStyle.Fill;
            _txtLogs.Multiline = true;
            _txtLogs.ReadOnly = true;
            _txtLogs.ScrollBars = ScrollBars.Both;
            _txtLogs.WordWrap = false;
            _txtLogs.BackColor = CInput;
            _txtLogs.ForeColor = Color.FromArgb(203, 213, 225);
            _txtLogs.BorderStyle = BorderStyle.FixedSingle;
            _txtLogs.Font = new Font("Consolas", 8.5f);
            right.Controls.Add(lt, 0, 0);
            right.Controls.Add(_txtLogs, 0, 1);

            root.Controls.Add(_gridSystem, 0, 0);
            root.Controls.Add(right, 1, 0);
            tab.Controls.Add(root);
            return tab;
        }

        private Control BuildStatus()
        {
            StatusStrip strip = new StatusStrip();
            strip.Dock = DockStyle.Fill;
            strip.BackColor = CHeader;
            strip.ForeColor = CMuted;
            strip.SizingGrip = false;
            _lblUpdated = new ToolStripStatusLabel("Cargando...");
            _lblUpdated.Spring = true;
            _lblUpdated.TextAlign = ContentAlignment.MiddleLeft;
            _lblUpdated.ForeColor = CMuted;
            ToolStripStatusLabel right = new ToolStripStatusLabel("Solo lectura  |  " + SnortData.SnortDir);
            right.ForeColor = CMuted;
            strip.Items.Add(_lblUpdated);
            strip.Items.Add(right);
            return strip;
        }

        private void RefreshData(bool interactive)
        {
            Cursor = Cursors.WaitCursor;
            try
            {
                _snap = SnortData.Load();
                bool combined = _snap.Mode.StartsWith("Conjunto", StringComparison.OrdinalIgnoreCase);
                _lblMode.Text = combined ? "MODO CONJUNTO CON THE FORTRESS" : "MODO AUTONOMO (SOLO SNORT)";
                _lblMode.ForeColor = combined ? CAccent : CGreen;
                _lblService.Text = "SnortIDS: " + _snap.ServiceSnort + "  |  npcap: " + _snap.ServiceNpcap;
                _lblService.ForeColor = _snap.ServiceSnort == "Running" ? CGreen : CRed;

                _cardServiceVal.Text = _snap.ServiceSnort;
                _cardServiceVal.ForeColor = _snap.ServiceSnort == "Running" ? CGreen : CRed;
                _cardServiceSub.Text = "npcap: " + _snap.ServiceNpcap + " | proceso: " + _snap.ProcSnort;

                _cardModeVal.Text = combined ? "CONJUNTO" : "AUTONOMO";
                _cardModeSub.Text = combined ? "The Fortress detectado" : "Sin The Fortress";

                _cardRulesVal.Text = _snap.Rules.Count + " reglas";
                _cardRulesSub.Text = _snap.Filters.Count + " filtros anti-ruido";

                _cardAlertsVal.Text = _snap.Alerts.Count.ToString("N0");
                _cardAlertsSub.Text = "Ultimas 24 h: " + _snap.Alerts24h.ToString("N0");

                if (_snap.Alerts.Count > 0)
                {
                    AlertInfo last = _snap.Alerts[_snap.Alerts.Count - 1];
                    _lblLastAlert.Text = "Ultima alerta: " + RelativeTime(last.When) + "  |  SID " + last.Sid + "  |  " + last.Msg + "  |  " + last.Src + " -> " + last.Dst;
                }
                else
                {
                    _lblLastAlert.Text = "Ultima alerta: sin alertas registradas";
                }

                UpdateTopGrid();
                RefreshAlertGrid();
                UpdateRulesGrid();
                UpdateFiltersGrid();
                UpdateSystemTab();

                _lblUpdated.Text = "Actualizado: " + DateTime.Now.ToString("HH:mm:ss") + "  |  Alertas: " + _snap.Alerts.Count + "  |  Reglas: " + _snap.Rules.Count + "  |  Errores: " + _snap.Errors.Count;
            }
            catch (Exception ex)
            {
                _lblUpdated.Text = "Error al actualizar: " + ex.Message;
                if (interactive) MessageBox.Show(this, "No se pudo actualizar la informacion:\r\n" + ex.Message, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            finally
            {
                Cursor = Cursors.Default;
            }
        }

        private static string RelativeTime(DateTime when)
        {
            TimeSpan d = DateTime.Now - when;
            if (d.TotalSeconds < 0) d = TimeSpan.Zero;
            if (d.TotalSeconds < 60) return "hace " + (int)d.TotalSeconds + " s";
            if (d.TotalMinutes < 60) return "hace " + (int)d.TotalMinutes + " min";
            if (d.TotalHours < 24) return "hace " + (int)d.TotalHours + " h";
            return "hace " + (int)d.TotalDays + " dias";
        }

        private void UpdateTopGrid()
        {
            _gridTop.Rows.Clear();
            Dictionary<int, DateTime> lastBy = new Dictionary<int, DateTime>();
            foreach (AlertInfo a in _snap.Alerts) lastBy[a.Sid] = a.When;
            foreach (var kv in _snap.SidCounts.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key).Take(10))
            {
                string msg;
                if (!_snap.SidMsgs.TryGetValue(kv.Key, out msg)) msg = "";
                DateTime last;
                string lastTxt = lastBy.TryGetValue(kv.Key, out last) ? last.ToString("dd/MM HH:mm:ss") : "-";
                _gridTop.Rows.Add(kv.Key, msg, kv.Value, lastTxt);
            }
        }

        private void RefreshAlertGrid()
        {
            if (_snap == null || _gridAlerts == null) return;
            _refreshingGrid = true;
            try
            {
                string q = (_txtSearch.Text ?? "").Trim().ToLowerInvariant();
                string[] toks = q.Length == 0 ? new string[0] : q.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                int limit = 500;
                switch (_cmbLimit.SelectedIndex)
                {
                    case 0: limit = 200; break;
                    case 1: limit = 500; break;
                    case 2: limit = 1500; break;
                    case 3: limit = 5000; break;
                }
                List<AlertInfo> rows = new List<AlertInfo>();
                for (int i = _snap.Alerts.Count - 1; i >= 0; i--)
                {
                    AlertInfo a = _snap.Alerts[i];
                    if (toks.Length > 0)
                    {
                        string hay = (a.Sid + " " + a.Msg + " " + a.Src + " " + a.Dst + " " + a.Proto + " " + a.Clase).ToLowerInvariant();
                        bool ok = true;
                        foreach (string tk in toks)
                        {
                            if (hay.IndexOf(tk, StringComparison.Ordinal) < 0) { ok = false; break; }
                        }
                        if (!ok) continue;
                    }
                    rows.Add(a);
                    if (rows.Count >= limit) break;
                }
                _gridAlerts.SuspendLayout();
                _gridAlerts.Rows.Clear();
                foreach (AlertInfo a in rows)
                {
                    int idx = _gridAlerts.Rows.Add(a.When.ToString("dd/MM HH:mm:ss"), a.Sid, a.Priority, a.Proto, a.Src, a.Dst, a.Msg);
                    _gridAlerts.Rows[idx].Tag = a;
                }
                _gridAlerts.ClearSelection();
                _gridAlerts.ResumeLayout();
                _lblCount.Text = "Mostrando " + rows.Count + " de " + _snap.Alerts.Count + " alertas";
                _txtDetail.Text = "";
            }
            finally { _refreshingGrid = false; }
        }

        private void UpdateAlertDetail()
        {
            if (_refreshingGrid || _snap == null) return;
            if (_gridAlerts.SelectedRows.Count == 0) { _txtDetail.Text = ""; return; }
            AlertInfo a = _gridAlerts.SelectedRows[0].Tag as AlertInfo;
            if (a == null) { _txtDetail.Text = ""; return; }
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("SID " + a.Sid + " (rev " + a.Rev + ")  |  Prioridad " + a.Priority + "  |  " + a.Proto + "  |  Clase: " + (a.Clase.Length == 0 ? "-" : a.Clase));
            sb.AppendLine("Hora: " + a.When.ToString("dd/MM/yyyy HH:mm:ss") + "  |  " + a.Src + "  ->  " + a.Dst);
            sb.AppendLine("Mensaje: " + a.Msg);
            sb.AppendLine("Original: " + a.Raw);
            _txtDetail.Text = sb.ToString();
        }

        private void UpdateRulesGrid()
        {
            if (_snap == null || _gridRules == null) return;
            string f = (_txtRuleSearch.Text ?? "").Trim().ToLowerInvariant();
            _gridRules.SuspendLayout();
            _gridRules.Rows.Clear();
            foreach (RuleInfo r in _snap.Rules)
            {
                if (f.Length > 0)
                {
                    string hay = (r.Sid + " " + r.Msg + " " + r.Clase + " " + r.Proto).ToLowerInvariant();
                    if (hay.IndexOf(f, StringComparison.Ordinal) < 0) continue;
                }
                _gridRules.Rows.Add(r.Sid, r.Proto, r.Prioridad, r.Clase, r.Msg);
            }
            _gridRules.ResumeLayout();
        }

        private void UpdateFiltersGrid()
        {
            if (_snap == null || _gridFilters == null) return;
            string f = (_txtRuleSearch.Text ?? "").Trim().ToLowerInvariant();
            _gridFilters.SuspendLayout();
            _gridFilters.Rows.Clear();
            foreach (FilterInfo fi in _snap.Filters.OrderBy(x => x.Sid))
            {
                if (f.Length > 0)
                {
                    string hay = (fi.Sid + " " + fi.Msg + " " + fi.Tipo + " " + fi.Track).ToLowerInvariant();
                    if (hay.IndexOf(f, StringComparison.Ordinal) < 0) continue;
                }
                _gridFilters.Rows.Add(fi.Sid, fi.Msg, fi.Tipo, fi.Track, fi.Count, fi.Seconds);
            }
            _gridFilters.ResumeLayout();
        }

        private void UpdateSystemTab()
        {
            _gridSystem.SuspendLayout();
            _gridSystem.Rows.Clear();
            AddSys("Modo", _snap.Mode);
            AddSys("Ruta Snort", _snap.SnortDir);
            AddSys("Binario snort.exe", SnortData.SnortExe + (File.Exists(SnortData.SnortExe) ? "" : "  (no encontrado)"));
            AddSys("Version Snort", _snap.SnortVersion);
            AddSys("Servicio SnortIDS", _snap.ServiceSnort);
            AddSys("Servicio npcap", _snap.ServiceNpcap);
            AddSys("Servicio AdGuardHome", _snap.ServiceAd);
            AddSys("Proceso snort.exe", _snap.ProcSnort);
            AddSys("Tarea Snort_Notify_Watcher", _snap.TaskNotify);
            AddSys("Tarea Snort_LogRotate", _snap.TaskRotate);
            AddSys("Tarea Snort_Health", _snap.TaskHealth);
            if (_snap.Mode.StartsWith("Conjunto", StringComparison.OrdinalIgnoreCase)) AddSys("Tarea AdGuardHome_Fortress_Watchdog", _snap.TaskWatchdog);
            AddSys("HOME_NET", SnortData.GetVar(_snap, "HOME_NET"));
            AddSys("LOCAL_IP", SnortData.GetVar(_snap, "LOCAL_IP"));
            AddSys("GATEWAY_IP", SnortData.GetVar(_snap, "GATEWAY_IP"));
            AddSys("EXTERNAL_NET", SnortData.GetVar(_snap, "EXTERNAL_NET"));
            AddSys("Reglas activas", _snap.Rules.Count.ToString());
            AddSys("Filtros event_filter", _snap.Filters.Count.ToString());
            AddSys("alert.ids", SnortData.FormatSize(_snap.AlertFileSize) + "  |  modificado: " + SnortData.FormatDate(_snap.AlertFileModified));
            AddSys("snort.conf", "modificado: " + SnortData.FormatDate(_snap.ConfModified));
            AddSys("rules\\local.rules", "modificado: " + SnortData.FormatDate(_snap.RulesModified));
            AddSys("etc\\threshold.conf", "modificado: " + SnortData.FormatDate(_snap.ThresholdModified));
            _gridSystem.ResumeLayout();

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("=== snort-health.log (ultimas lineas) ===");
            sb.AppendLine(_snap.HealthTail);
            sb.AppendLine();
            sb.AppendLine("=== snort-notify.log (ultimas lineas) ===");
            sb.AppendLine(_snap.NotifyTail);
            if (_snap.Errors.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("=== Avisos de lectura ===");
                foreach (string e in _snap.Errors) sb.AppendLine(e);
            }
            _txtLogs.Text = sb.ToString();
        }

        private void AddSys(string prop, string val)
        {
            _gridSystem.Rows.Add(prop, val);
        }

        private void ExportCsv()
        {
            if (_snap == null) return;
            using (SaveFileDialog dlg = new SaveFileDialog())
            {
                dlg.Filter = "CSV (*.csv)|*.csv";
                dlg.FileName = "alertas-snort-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".csv";
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    string q = (_txtSearch.Text ?? "").Trim().ToLowerInvariant();
                    string[] toks = q.Length == 0 ? new string[0] : q.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    StringBuilder sb = new StringBuilder();
                    sb.AppendLine("Hora;SID;Revision;Prioridad;Protocolo;Origen;Destino;Clase;Mensaje");
                    int count = 0;
                    for (int i = _snap.Alerts.Count - 1; i >= 0; i--)
                    {
                        AlertInfo a = _snap.Alerts[i];
                        if (toks.Length > 0)
                        {
                            string hay = (a.Sid + " " + a.Msg + " " + a.Src + " " + a.Dst + " " + a.Proto + " " + a.Clase).ToLowerInvariant();
                            bool ok = true;
                            foreach (string tk in toks)
                            {
                                if (hay.IndexOf(tk, StringComparison.Ordinal) < 0) { ok = false; break; }
                            }
                            if (!ok) continue;
                        }
                        sb.AppendLine(Csv(a.When.ToString("dd/MM/yyyy HH:mm:ss")) + ";" + a.Sid + ";" + a.Rev + ";" + a.Priority + ";" + Csv(a.Proto) + ";" + Csv(a.Src) + ";" + Csv(a.Dst) + ";" + Csv(a.Clase) + ";" + Csv(a.Msg));
                        count++;
                    }
                    File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
                    MessageBox.Show(this, "Exportadas " + count + " alertas a:\r\n" + dlg.FileName, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "No se pudo exportar:\r\n" + ex.Message, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
        }

        private static string Csv(string v)
        {
            if (v == null) return "";
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }

        private void OpenFolder()
        {
            string dir = Path.Combine(SnortData.SnortDir, "log");
            if (!Directory.Exists(dir))
            {
                MessageBox.Show(this, "No existe la carpeta:\r\n" + dir, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try { Process.Start("explorer.exe", "\"" + dir + "\""); }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        }

        private void OpenAlertFile()
        {
            string file = SnortData.AlertFile;
            if (!File.Exists(file))
            {
                MessageBox.Show(this, "No existe el archivo:\r\n" + file, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try { Process.Start("notepad.exe", "\"" + file + "\""); }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        }

        private void RunElevatedCmd(string cmdFile)
        {
            if (!File.Exists(cmdFile))
            {
                MessageBox.Show(this, "No se encontro:\r\n" + cmdFile + "\r\n\r\nInstala Snort Fortress con INSTALAR_SNORT.cmd.", "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("cmd.exe", "/c \"" + cmdFile + "\"");
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                psi.WorkingDirectory = Path.GetDirectoryName(cmdFile);
                Process.Start(psi);
            }
            catch (Win32Exception ex)
            {
                if (ex.NativeErrorCode != 1223)
                {
                    MessageBox.Show(this, "No se pudo iniciar:\r\n" + ex.Message, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "No se pudo iniciar:\r\n" + ex.Message, "Snort Fortress", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }
}
