using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace DiskSentinel
{
    // ==================== 文件事件 ====================
    public class FileEvent
    {
        public DateTime Time;
        public string Action;
        public string Path;
        public string ProcessName;      // 占用者（Restart Manager 查出）
        public string Lockers;          // 原始占用者字符串
        public long Size;

        public string ToLine()
        {
            string sz = Size >= 0 ? Size.ToString() : "-";
            return string.Format("{0:yyyy-MM-dd HH:mm:ss.fff}\t{1,-8}\t{2}\t{3}\t{4}",
                Time, Action,
                string.IsNullOrEmpty(ProcessName) ? "-" : ProcessName,
                sz, Path);
        }
    }

    // ==================== 磁盘容量 ====================
    public static class DiskInfo
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetDiskFreeSpaceEx(string dir, out ulong free, out ulong total, out ulong totalFree);

        public static void Get(string drive, out double totalGB, out double freeGB)
        {
            totalGB = 0; freeGB = 0;
            try
            {
                ulong free, total, totalFree;
                if (GetDiskFreeSpaceEx(drive + "\\", out free, out total, out totalFree))
                {
                    totalGB = total / 1073741824.0;
                    freeGB = free / 1073741824.0;
                }
            }
            catch { }
        }
    }


    // ==================== 文件系统监视 ====================
    public class FileMonitor
    {
        public event Action<FileEvent> OnEvent;

        List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
        public bool Running { get; private set; }
        public int EventCount { get; private set; }

        // 读写识别器
        ReadWriteDetector rwDetector = new ReadWriteDetector();

        List<string> processNames = new List<string>();
        object procLock = new object();

        string[] excludes = new string[]
        {
            "\\windows\\logs\\",
            "\\$recycle.bin\\",
            "\\system volume information\\",
            "\\windows\\softwaredistribution\\",
            "\\windows\\prefetch\\",
            "\\windows\\winsxs\\",
            "\\windows\\servicing\\",
            "\\$winreagent\\",
            "\\programdata\\microsoft\\windows defender\\",
            "\\node_modules\\",
            "\\__pycache__\\",
            "\\appdata\\local\\microsoft\\windows\\inetcache\\",
            "\\appdata\\local\\packages\\",
            "\\windows\\system32\\winevt\\logs\\",
            "\\programdata\\huorong\\",
            "\\disksentinel_logs\\",
            "\\disksentinel",
        };

        EtwRealtime etw = null;
        public string EtwStatus = "";
        public bool EtwActive = false;

        public void Start(string[] roots)
        {
            Running = true;

            // ===== ETW（内核级监视）=====
            // 注意：EtwRealtime 的事件消费链路（EventRecordCallback）尚未实现，
            // 开启会造成 ProcessTrace 无回调消费 → 堆损坏 0xc0000374 崩溃。
            // 因此默认不启用；FileSystemWatcher 已能覆盖全部需求。
            // 若将来补全回调，把 USE_ETW 改成 true 即可。
            const bool USE_ETW = false;

            if (USE_ETW)
            {
                try
                {
                    etw = new EtwRealtime();
                    if (etw.Start())
                    {
                        EtwActive = true;
                        EtwStatus = "ETW 已启用（内核级）";
                    }
                    else
                    {
                        EtwStatus = "ETW 降级: " + etw.Status;
                    }
                }
                catch (Exception ex)
                {
                    EtwStatus = "ETW 不可用: " + ex.Message;
                }
            }
            else
            {
                EtwActive = false;
                EtwStatus = "ETW 未启用（使用 FileSystemWatcher）";
            }

            foreach (string root in roots)
            {
                if (!Directory.Exists(root)) continue;
                try
                {
                    FileSystemWatcher w = new FileSystemWatcher(root);
                    w.IncludeSubdirectories = true;
                    w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName |
                                     NotifyFilters.LastWrite | NotifyFilters.Size |
                                     NotifyFilters.CreationTime;
                    w.InternalBufferSize = 64 * 1024;

                    w.Created += delegate(object s, FileSystemEventArgs e) { Emit("CREATE", e.FullPath); };
                    w.Changed += delegate(object s, FileSystemEventArgs e) { Emit("MODIFY", e.FullPath); };
                    w.Deleted += delegate(object s, FileSystemEventArgs e) { Emit("DELETE", e.FullPath); };
                    w.Renamed += delegate(object s, RenamedEventArgs e) { Emit("RENAME", e.FullPath); };

                    w.EnableRaisingEvents = true;
                    watchers.Add(w);
                }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine("监听失败 " + root + ": " + ex.Message);
                }
            }

            Thread t = new Thread(ProcessScanLoop);
            t.IsBackground = true;
            t.Start();
        }

        void ProcessScanLoop()
        {
            while (Running)
            {
                try
                {
                    List<string> names = new List<string>();
                    foreach (System.Diagnostics.Process p in System.Diagnostics.Process.GetProcesses())
                    {
                        try { names.Add(p.ProcessName.ToLowerInvariant()); }
                        catch { }
                    }
                    lock (procLock) { processNames = names; }
                }
                catch { }
                Thread.Sleep(3000);
            }
        }

        bool IsExcluded(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;
            string low = path.ToLowerInvariant();
            foreach (string ex in excludes)
                if (low.Contains(ex)) return true;
            return false;
        }

        void Emit(string action, string path)
        {
            if (!Running || IsExcluded(path)) return;
            // 排除自己
            string low = path.ToLowerInvariant();
            if (low.Contains("disksentinel_logs") || low.Contains("disksentinel.exe") ||
                low.EndsWith("\\desktop\\disksentinel_")) return;

            FileEvent fe = new FileEvent();
            fe.Time = DateTime.Now;
            fe.Path = path;
            fe.Size = -1;

            try
            {
                if (action != "DELETE" && File.Exists(path))
                    fe.Size = new FileInfo(path).Length;
            }
            catch { }

            // ===== 关键：识别是读还是写 =====
            string rwType = action;
            try
            {
                rwType = rwDetector.Analyze(path, action);
            }
            catch { }
            fe.Action = rwType;

            // 关键：用 Restart Manager 查真正的占用者
            string lockers = null;
            try
            {
                lockers = FileLocker.WhoIsLocking(path, false);
                // 第一次查不到时，延迟重试（给进程留时间）
                if (string.IsNullOrEmpty(lockers))
                {
                    System.Threading.Thread.Sleep(60);
                    lockers = FileLocker.WhoIsLocking(path, false);
                }
            }
            catch { }

            if (!string.IsNullOrEmpty(lockers))
            {
                fe.Lockers = lockers;
                // 取第一个作为主进程名
                int comma = lockers.IndexOf(',');
                fe.ProcessName = comma > 0 ? lockers.Substring(0, comma) : lockers;
            }
            else
            {
                // 查不到占用者时，回退到启发式
                fe.ProcessName = GuessProcess(path);
            }

            EventCount++;
            Action<FileEvent> h = OnEvent;
            if (h != null) h(fe);
        }

        string GuessProcess(string path)
        {
            string lower = path.ToLowerInvariant();
            string fileName = Path.GetFileNameWithoutExtension(lower);

            lock (procLock)
            {
                foreach (string pn in processNames)
                {
                    if (pn.Length > 3 && fileName.Contains(pn)) return pn;
                }
                foreach (string pn in processNames)
                {
                    if (pn.Length > 4 && lower.Contains("\\" + pn)) return pn;
                }
            }

            string ext = Path.GetExtension(lower);
            switch (ext)
            {
                case ".mca": case ".nbt": return "(Minecraft?)";
                case ".blend": return "(Blender?)";
                case ".psd": return "(Photoshop?)";
                case ".sb3": return "(Scratch)";
                case ".pmx": case ".vmd": return "(MMD?)";
            }
            return "(未知)";
        }

        public void Stop()
        {
            Running = false;

            // 停止 ETW
            if (etw != null)
            {
                try { etw.Stop(); } catch { }
                etw = null;
                EtwActive = false;
            }

            foreach (FileSystemWatcher w in watchers)
            {
                try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
            }
            watchers.Clear();
        }
    }

    // ==================== 主窗口 ====================
    public class MainForm : Form
    {
        // UI
        TextBox txtLog;
        ListView listEvents;
        ComboBox cmbDrive;
        Button btnStart, btnStop, btnClear, btnOpenLog, btnSaveAs;
        Label lblStatus, lblStats, lblPrivilege;
        CheckedListBox chkFilters;
        NumericUpDown numFlush;
        System.Windows.Forms.Timer uiTimer, diskTimer;

        // 数据
        FileMonitor monitor;
        StreamWriter logWriter;
        string logPath;
        long eventCount = 0;
        DateTime startTime;
        Queue<FileEvent> pending = new Queue<FileEvent>();
        object queueLock = new object();

        // 是否管理员权限（必须在构造窗体之前确定，否则界面会显示成普通模式）
        bool isElevated = false;

        public bool IsElevated
        {
            get { return isElevated; }
            set { isElevated = value; UpdatePrivilegeUI(); }
        }

        const int MAX_UI_ROWS = 2000;

        public MainForm()
        {
            Text = "DiskSentinel - 磁盘监护";
            ClientSize = new Size(1080, 700);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei", 9);
            MinimumSize = new Size(900, 560);

            BuildUI();
            RefreshDrives();

            monitor = new FileMonitor();
            monitor.OnEvent += OnFileEvent;

            uiTimer = new System.Windows.Forms.Timer();
            uiTimer.Interval = 250;
            uiTimer.Tick += delegate { FlushToUI(); };
            uiTimer.Start();

            diskTimer = new System.Windows.Forms.Timer();
            diskTimer.Interval = 2000;
            diskTimer.Tick += delegate { UpdateDiskInfo(); };
            diskTimer.Start();
        }

        void BuildUI()
        {
            // === 顶部工具栏 ===
            Panel top = new Panel();
            top.Dock = DockStyle.Top;
            top.Height = 92;
            top.BackColor = Color.FromArgb(245, 246, 250);
            top.Padding = new Padding(10);

            Label l1 = new Label();
            l1.Text = "监视磁盘:";
            l1.Location = new Point(12, 14);
            l1.AutoSize = true;
            top.Controls.Add(l1);

            cmbDrive = new ComboBox();
            cmbDrive.Location = new Point(85, 11);
            cmbDrive.Size = new Size(90, 24);
            cmbDrive.DropDownStyle = ComboBoxStyle.DropDownList;
            top.Controls.Add(cmbDrive);

            btnStart = new Button();
            btnStart.Text = "开始监视";
            btnStart.Location = new Point(185, 10);
            btnStart.Size = new Size(95, 27);
            btnStart.BackColor = Color.FromArgb(70, 160, 90);
            btnStart.ForeColor = Color.White;
            btnStart.FlatStyle = FlatStyle.Flat;
            btnStart.Click += delegate { StartMonitor(); };
            top.Controls.Add(btnStart);

            btnStop = new Button();
            btnStop.Text = "停止";
            btnStop.Location = new Point(288, 10);
            btnStop.Size = new Size(70, 27);
            btnStop.Enabled = false;
            btnStop.Click += delegate { StopMonitor(); };
            top.Controls.Add(btnStop);

            btnClear = new Button();
            btnClear.Text = "清空";
            btnClear.Location = new Point(366, 10);
            btnClear.Size = new Size(70, 27);
            btnClear.Click += delegate { ClearView(); };
            top.Controls.Add(btnClear);

            btnOpenLog = new Button();
            btnOpenLog.Text = "打开日志目录";
            btnOpenLog.Location = new Point(444, 10);
            btnOpenLog.Size = new Size(105, 27);
            btnOpenLog.Click += delegate { OpenLogDir(); };
            top.Controls.Add(btnOpenLog);

            btnSaveAs = new Button();
            btnSaveAs.Text = "另存为...";
            btnSaveAs.Location = new Point(556, 10);
            btnSaveAs.Size = new Size(85, 27);
            btnSaveAs.Click += delegate { SaveAs(); };
            top.Controls.Add(btnSaveAs);

            // 过滤器
            Label l2 = new Label();
            l2.Text = "记录类型:";
            l2.Location = new Point(12, 50);
            l2.AutoSize = true;
            top.Controls.Add(l2);

            chkFilters = new CheckedListBox();
            chkFilters.Location = new Point(85, 46);
            chkFilters.Size = new Size(370, 40);
            chkFilters.CheckOnClick = true;
            chkFilters.MultiColumn = true;
            chkFilters.ColumnWidth = 88;
            chkFilters.Items.Add("CREATE", true);
            chkFilters.Items.Add("MODIFY", true);
            chkFilters.Items.Add("DELETE", true);
            chkFilters.Items.Add("RENAME", true);
            top.Controls.Add(chkFilters);

            Label l3 = new Label();
            l3.Text = "刷新间隔(秒):";
            l3.Location = new Point(470, 50);
            l3.AutoSize = true;
            top.Controls.Add(l3);

            numFlush = new NumericUpDown();
            numFlush.Location = new Point(570, 47);
            numFlush.Size = new Size(55, 24);
            numFlush.Minimum = 1;
            numFlush.Maximum = 60;
            numFlush.Value = 2;
            top.Controls.Add(numFlush);

            // === 底部状态栏 ===
            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 62;
            bottom.BackColor = Color.FromArgb(240, 242, 248);

            // 权限状态标签（只读显示，提权由 app.manifest 自动完成）
            lblPrivilege = new Label();
            lblPrivilege.Dock = DockStyle.Right;
            lblPrivilege.Width = 210;
            lblPrivilege.TextAlign = ContentAlignment.MiddleRight;
            lblPrivilege.Padding = new Padding(0, 0, 12, 0);
            lblPrivilege.Font = new Font("Microsoft YaHei", 9, FontStyle.Bold);
            bottom.Controls.Add(lblPrivilege);

            lblStatus = new Label();
            lblStatus.Dock = DockStyle.Top;
            lblStatus.Height = 26;
            lblStatus.TextAlign = ContentAlignment.MiddleLeft;
            lblStatus.Padding = new Padding(10, 0, 0, 0);
            bottom.Controls.Add(lblStatus);

            lblStats = new Label();
            lblStats.Dock = DockStyle.Fill;
            lblStats.TextAlign = ContentAlignment.MiddleLeft;
            lblStats.Padding = new Padding(10, 0, 0, 0);
            lblStats.Text = "";
            lblStats.ForeColor = Color.FromArgb(90, 90, 90);
            // Fill 必须最后加入，否则会被 Right 停靠的控件抢占空间
            bottom.Controls.Add(lblStats);
            lblStats.BringToFront();

            // === 中间：事件列表 ===
            listEvents = new ListView();
            listEvents.Dock = DockStyle.Fill;
            listEvents.View = View.Details;
            listEvents.FullRowSelect = true;
            listEvents.GridLines = true;
            listEvents.Columns.Add("时间", 155);
            listEvents.Columns.Add("动作", 65);
            listEvents.Columns.Add("进程", 130);
            listEvents.Columns.Add("大小", 80, HorizontalAlignment.Right);
            listEvents.Columns.Add("路径", 620);
            listEvents.BackColor = Color.White;

            Controls.Add(listEvents);
            Controls.Add(bottom);
            Controls.Add(top);

            UpdatePrivilegeUI();
        }

        /// <summary>
        /// 根据实际权限刷新状态栏显示（提权状态在构造函数中已确定）
        /// </summary>
        void UpdatePrivilegeUI()
        {
            if (lblPrivilege != null)
            {
                lblPrivilege.Text = IsElevated ? "✓ 管理员权限" : "普通权限";
                lblPrivilege.ForeColor = IsElevated
                    ? Color.FromArgb(30, 100, 30)
                    : Color.FromArgb(160, 80, 0);
            }

            if (lblStatus != null)
            {
                lblStatus.Text = IsElevated
                    ? "● 就绪（管理员模式 - 文件系统监视就绪）"
                    : "● 就绪（普通模式 - 仅 FileSystemWatcher）";
                lblStatus.ForeColor = IsElevated
                    ? Color.FromArgb(30, 130, 60)
                    : Color.FromArgb(60, 100, 160);
            }
        }

        void RefreshDrives()
        {
            cmbDrive.Items.Clear();
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                try
                {
                    if (d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable))
                    {
                        cmbDrive.Items.Add(d.Name.TrimEnd('\\'));
                    }
                }
                catch { }
            }
            if (cmbDrive.Items.Count > 0) cmbDrive.SelectedIndex = 0;
        }

        void StartMonitor()
        {
            if (cmbDrive.SelectedItem == null)
            {
                MessageBox.Show("请先选择磁盘");
                return;
            }

            string drive = cmbDrive.SelectedItem.ToString();

            // 创建日志
            string logDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "DiskSentinel_Logs");
            Directory.CreateDirectory(logDir);
            logPath = Path.Combine(logDir,
                string.Format("diskmonitor_{0}_{1}.log",
                    drive.Replace(":", "").Replace("\\", ""),
                    DateTime.Now.ToString("yyyyMMdd_HHmmss")));

            try
            {
                logWriter = new StreamWriter(logPath, false, new UTF8Encoding(true));
                logWriter.AutoFlush = true;

                // 日志头
                logWriter.WriteLine("=" .PadRight(100, '='));
                logWriter.WriteLine("DiskSentinel 磁盘监护日志");
                logWriter.WriteLine("=".PadRight(100, '='));
                logWriter.WriteLine("监视磁盘 : " + drive);
                logWriter.WriteLine("开始时间 : " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                logWriter.WriteLine("计算机名 : " + Environment.MachineName);
                logWriter.WriteLine("用户名   : " + Environment.UserName);
                logWriter.WriteLine("系统     : " + Environment.OSVersion.VersionString);
                logWriter.WriteLine("=".PadRight(100, '='));
                logWriter.WriteLine();
                logWriter.WriteLine("时间\t动作\t进程\t大小\t路径");
                logWriter.WriteLine("-".PadRight(100, '-'));
            }
            catch (Exception ex)
            {
                MessageBox.Show("无法创建日志: " + ex.Message);
                return;
            }

            try
            {
                monitor.Start(new string[] { drive + "\\" });
                eventCount = 0;
                startTime = DateTime.Now;

                btnStart.Enabled = false;
                btnStop.Enabled = true;
                cmbDrive.Enabled = false;

                lblStatus.Text = "● 正在监视 " + drive + "  →  " + logPath;
                lblStatus.ForeColor = Color.FromArgb(200, 60, 60);
            }
            catch (Exception ex)
            {
                MessageBox.Show("启动监视失败: " + ex.Message + "\n\n" + ex.StackTrace,
                    "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        void StopMonitor()
        {
            monitor.Stop();

            if (logWriter != null)
            {
                try
                {
                    logWriter.WriteLine();
                    logWriter.WriteLine("=".PadRight(100, '='));
                    logWriter.WriteLine("停止时间 : " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                    logWriter.WriteLine("总事件数 : " + eventCount);
                    logWriter.WriteLine("=".PadRight(100, '='));
                    logWriter.Flush();
                    logWriter.Close();
                }
                catch { }
                logWriter = null;
            }

            btnStart.Enabled = true;
            btnStop.Enabled = false;
            cmbDrive.Enabled = true;
            lblStatus.Text = "● 已停止 - 日志已保存";
            lblStatus.ForeColor = Color.FromArgb(60, 100, 160);
        }

        void OnFileEvent(FileEvent fe)
        {
            // 过滤
            if (chkFilters.InvokeRequired)
            {
                chkFilters.BeginInvoke(new Action<FileEvent>(OnFileEvent), fe);
                return;
            }

            // 过滤：按基础动作类型判断（READ/WRITE 都归入 MODIFY）
            string baseAction = fe.Action;
            if (baseAction.StartsWith("WRITE") || baseAction == "READ" || baseAction == "TOUCH" || baseAction == "ACCESS")
                baseAction = "MODIFY";

            bool want = false;
            for (int i = 0; i < chkFilters.Items.Count; i++)
            {
                if (chkFilters.GetItemChecked(i) && chkFilters.Items[i].ToString() == baseAction)
                {
                    want = true;
                    break;
                }
            }
            if (!want) return;

            eventCount++;

            // 写日志
            if (logWriter != null)
            {
                try { logWriter.WriteLine(fe.ToLine()); }
                catch { }
            }

            lock (queueLock)
            {
                pending.Enqueue(fe);
                // 限制队列
                while (pending.Count > 5000) pending.Dequeue();
            }
        }

        void FlushToUI()
        {
            List<FileEvent> batch = new List<FileEvent>();
            lock (queueLock)
            {
                while (pending.Count > 0)
                {
                    batch.Add(pending.Dequeue());
                    if (batch.Count >= 200) break;
                }
            }

            if (batch.Count == 0) return;

            listEvents.BeginUpdate();
            foreach (FileEvent fe in batch)
            {
                ListViewItem item = new ListViewItem(fe.Time.ToString("HH:mm:ss.fff"));
                item.SubItems.Add(fe.Action);
                item.SubItems.Add(fe.ProcessName);
                item.SubItems.Add(fe.Size >= 0 ? FormatSize(fe.Size) : "-");
                item.SubItems.Add(fe.Path);

                switch (fe.Action)
                {
                    case "CREATE": item.ForeColor = Color.FromArgb(30, 130, 60); break;
                    case "DELETE": item.ForeColor = Color.FromArgb(190, 50, 50); break;
                    case "MODIFY": item.ForeColor = Color.FromArgb(180, 120, 20); break;
                    case "RENAME": item.ForeColor = Color.FromArgb(90, 80, 180); break;
                }

                listEvents.Items.Insert(0, item);
            }

            while (listEvents.Items.Count > MAX_UI_ROWS)
                listEvents.Items.RemoveAt(listEvents.Items.Count - 1);

            listEvents.EndUpdate();

            // 自动滚动到顶
            if (listEvents.Items.Count > 0)
                listEvents.EnsureVisible(0);

            // 更新状态
            TimeSpan elapsed = DateTime.Now - startTime;
            lblStats.Text = string.Format(
                "事件: {0:N0}    运行: {1:hh\\:mm\\:ss}    速率: {2:F1} 事件/秒",
                eventCount, elapsed, elapsed.TotalSeconds > 0 ? eventCount / elapsed.TotalSeconds : 0);
        }

        void UpdateDiskInfo()
        {
            if (cmbDrive.SelectedItem == null) return;
            string drive = cmbDrive.SelectedItem.ToString();
            double total, free;
            DiskInfo.Get(drive, out total, out free);
            double usedPct = total > 0 ? (1 - free / total) * 100 : 0;

            string diskInfo = string.Format("磁盘 {0}: {1:F1}GB / {2:F1}GB (已用 {3:F1}%)",
                drive, free, total, usedPct);

            if (lblStats.Text.Length > 0 && lblStats.Text.Contains("事件"))
            {
                string[] parts = lblStats.Text.Split(new string[] { "    " }, StringSplitOptions.None);
                lblStats.Text = parts[0] + (parts.Length > 1 ? "    " + parts[1] : "") + "    " + diskInfo;
            }
        }

        void ClearView()
        {
            listEvents.Items.Clear();
            eventCount = 0;
            startTime = DateTime.Now;
        }

        void OpenLogDir()
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "DiskSentinel_Logs");
            Directory.CreateDirectory(dir);
            System.Diagnostics.Process.Start("explorer.exe", dir);
        }

        void SaveAs()
        {
            SaveFileDialog sfd = new SaveFileDialog();
            sfd.Filter = "日志文件 (*.log)|*.log|文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*";
            sfd.FileName = "diskmonitor_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".log";
            if (sfd.ShowDialog() != DialogResult.OK) return;

            try
            {
                using (StreamWriter w = new StreamWriter(sfd.FileName, false, new UTF8Encoding(true)))
                {
                    w.WriteLine("时间\t动作\t进程\t大小\t路径");
                    foreach (ListViewItem i in listEvents.Items)
                    {
                        w.Write(i.SubItems[0].Text);
                        for (int k = 1; k < i.SubItems.Count; k++)
                            w.Write("\t" + i.SubItems[k].Text);
                        w.WriteLine();
                    }
                }
                MessageBox.Show("已保存到:\n" + sfd.FileName);
            }
            catch (Exception ex)
            {
                MessageBox.Show("保存失败: " + ex.Message);
            }
        }

        static string FormatSize(long bytes)
        {
            if (bytes < 1024) return bytes + " B";
            if (bytes < 1048576) return (bytes / 1024.0).ToString("F1") + " KB";
            if (bytes < 1073741824) return (bytes / 1048576.0).ToString("F1") + " MB";
            return (bytes / 1073741824.0).ToString("F2") + " GB";
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (monitor != null) monitor.Stop();
            if (logWriter != null)
            {
                try { logWriter.Close(); } catch { }
            }
            base.OnFormClosing(e);
        }
    }

    // ==================== 入口 ====================
    public static class Program
    {
        /// <summary>
        /// 把致命异常写到桌面，方便排查闪退
        /// </summary>
        public static void LogFatal(string tag, Exception ex)
        {
            try
            {
                string f = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                    "DiskSentinel_crash.log");
                using (StreamWriter w = new StreamWriter(f, true, new UTF8Encoding(true)))
                {
                    w.WriteLine("===== " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")
                        + " [" + tag + "] =====");
                    w.WriteLine(ex == null ? "(null exception)" : ex.ToString());
                    w.WriteLine();
                }
            }
            catch { }
        }

        [STAThread]
        static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // 未捕获异常记录到文件，避免静默闪退
            Application.ThreadException += delegate(object s, System.Threading.ThreadExceptionEventArgs e)
            {
                LogFatal("UI 线程异常", e.Exception);
                MessageBox.Show("发生错误: " + e.Exception.Message, "错误",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            };
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e)
            {
                LogFatal("未处理异常", e.ExceptionObject as Exception);
            };

            // ===== 权限检查 =====
            // app.manifest 声明了 requireAdministrator：双击 exe 时 Windows
            // 会自动弹 UAC，正常情况下到这里已经是管理员权限。
            // 若因组策略等原因仍不是管理员，这里静默尝试重启提权一次。
            bool isAdmin = UacHelper.IsAdmin();

            if (!isAdmin && UacHelper.RestartAsAdmin())
                return;   // 提权进程已启动，当前进程退出

            try
            {
                // ★ 关键：必须在构造窗体之前确定权限，
                //   因为 BuildUI() 在构造函数里就会读取 IsElevated 渲染状态栏。
                MainForm form = new MainForm();
                form.IsElevated = isAdmin;
                Application.Run(form);
            }
            catch (Exception ex)
            {
                LogFatal("启动失败", ex);
                MessageBox.Show("启动失败: " + ex.Message + "\n\n" + ex.StackTrace,
                    "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
