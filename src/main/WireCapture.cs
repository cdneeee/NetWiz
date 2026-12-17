using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

public static class NetWizWire {
    const string Pcap = "wpcap.dll";
    const uint LoadDllDirectoryAndSystem32 = 0x100 | 0x800;
    const string Filter = "arp or ip or ip6 or ether proto 0x8892 or ether proto 0x88cc or vlan";
    static readonly object output = new object();
    static readonly Dictionary<int, Capture> captures = new Dictionary<int, Capture>();
    static readonly ChangeCallback networkChanged = delegate { Write("{\"event\":\"topology\"}"); };
    static IntPtr module;

    [StructLayout(LayoutKind.Sequential)]
    struct Program { public uint Length; public IntPtr Instructions; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);
    delegate void ChangeCallback(IntPtr context, IntPtr row, int change);
    [DllImport("iphlpapi.dll")]
    static extern uint NotifyIpInterfaceChange(ushort family, ChangeCallback callback, IntPtr context, bool initial, out IntPtr handle);
    [DllImport("iphlpapi.dll")]
    static extern uint NotifyRouteChange2(ushort family, ChangeCallback callback, IntPtr context, bool initial, out IntPtr handle);
    [DllImport("iphlpapi.dll")]
    static extern uint CancelMibChangeNotify2(IntPtr handle);
    static IntPtr routeChanges;
    static IntPtr interfaceChanges;
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern IntPtr pcap_open_live(string name, int snaplen, int promiscuous, int timeout, StringBuilder error);
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern int pcap_datalink(IntPtr handle);
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern int pcap_setnonblock(IntPtr handle, int enabled, StringBuilder error);
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern int pcap_compile(IntPtr handle, ref Program program, string filter, int optimize, uint netmask);
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern int pcap_setfilter(IntPtr handle, ref Program program);
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern void pcap_freecode(ref Program program);
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern int pcap_next_ex(IntPtr handle, out IntPtr header, out IntPtr data);
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern int pcap_sendpacket(IntPtr handle, byte[] bytes, int length);
    [DllImport(Pcap, CallingConvention = CallingConvention.Cdecl)]
    static extern void pcap_close(IntPtr handle);

    public static void Write(string line) {
        lock (output) Console.WriteLine(line);
    }

    public static void WatchChanges() {
        NetworkChange.NetworkAddressChanged += delegate { Write("{\"event\":\"topology\"}"); };
        NotifyIpInterfaceChange(0, networkChanged, IntPtr.Zero, false, out interfaceChanges);
        NotifyRouteChange2(0, networkChanged, IntPtr.Zero, false, out routeChanges);
    }

    public static bool Listen(int index, string guid) {
        if (captures.ContainsKey(index)) return true;
        Guid parsed;
        if (!Guid.TryParse(guid, out parsed)) throw new ArgumentException("Invalid adapter identity.");
        if (module == IntPtr.Zero) {
            string dll = System.IO.Path.Combine(Environment.SystemDirectory, "Npcap", Pcap);
            module = LoadLibraryEx(dll, IntPtr.Zero, LoadDllDirectoryAndSystem32);
        }
        if (module == IntPtr.Zero) throw new InvalidOperationException("Live monitoring needs the Npcap driver.");
        var error = new StringBuilder(256);
        IntPtr handle = pcap_open_live(@"\Device\NPF_" + parsed.ToString("B").ToUpperInvariant(), 768, 0, 10, error);
        if (handle == IntPtr.Zero) throw new InvalidOperationException("Could not monitor this adapter: " + error);
        try {
            if (pcap_datalink(handle) != 1) throw new InvalidOperationException("This adapter does not expose Ethernet frames.");
            var program = new Program();
            if (pcap_compile(handle, ref program, Filter, 1, UInt32.MaxValue) != 0) throw new InvalidOperationException("Could not prepare the monitoring filter.");
            try {
                if (pcap_setfilter(handle, ref program) != 0) throw new InvalidOperationException("Could not enable the monitoring filter.");
            } finally { pcap_freecode(ref program); }
            if (pcap_setnonblock(handle, 1, error) != 0) throw new InvalidOperationException(error.ToString());
            captures[index] = new Capture(index, handle);
            return true;
        } catch { pcap_close(handle); throw; }
    }

    public static void Stop(int index) {
        Capture capture;
        if (!captures.TryGetValue(index, out capture)) return;
        captures.Remove(index);
        capture.Close();
    }

    public static void StopAll() {
        foreach (int index in new List<int>(captures.Keys)) Stop(index);
        if (interfaceChanges != IntPtr.Zero) CancelMibChangeNotify2(interfaceChanges);
        if (routeChanges != IntPtr.Zero) CancelMibChangeNotify2(routeChanges);
    }

    public static bool Send(int index, byte[] bytes) {
        Capture capture;
        if (!captures.TryGetValue(index, out capture)) throw new InvalidOperationException("The selected adapter is not being monitored.");
        if (!capture.Send(bytes)) throw new InvalidOperationException("The adapter could not send the request.");
        return true;
    }

    sealed class Capture {
        readonly IntPtr handle;
        readonly int index;
        readonly Thread reader;
        readonly object access = new object();
        readonly Stopwatch clock = Stopwatch.StartNew();
        readonly Dictionary<string, long> observed = new Dictionary<string, long>();
        volatile bool running = true;

        public Capture(int index, IntPtr handle) {
            this.index = index;
            this.handle = handle;
            reader = new Thread(Read) { IsBackground = true };
            reader.Start();
        }

        void Read() {
            while (running) {
                byte[] bytes = null;
                int result;
                lock (access) {
                    IntPtr header, frame;
                    result = pcap_next_ex(handle, out header, out frame);
                    if (result == 1) {
                        int length = Marshal.ReadInt32(header, 8);
                        if (length >= 14 && length <= 768) {
                            bytes = new byte[length];
                            Marshal.Copy(frame, bytes, 0, length);
                        }
                    }
                }
                if (result < 0) { Write("{\"event\":\"lost\",\"index\":" + index + "}"); return; }
                if (bytes != null) {
                    int length = ObservedLength(bytes);
                    if (length > 0) Write("{\"event\":\"frame\",\"index\":" + index + ",\"bytes\":\"" + Convert.ToBase64String(bytes, 0, length) + "\"}");
                }
                else Thread.Sleep(10);
            }
        }

        static int Number(byte[] bytes, int offset) {
            return (bytes[offset] << 8) | bytes[offset + 1];
        }

        int ObservedLength(byte[] bytes) {
            int offset = 14;
            int type = Number(bytes, 12);
            while (type == 0x8100 || type == 0x88a8) {
                if (bytes.Length < offset + 4) return 0;
                type = Number(bytes, offset + 2);
                offset += 4;
            }
            if (type == 0x0806 || type == 0x8892) return bytes.Length;
            if (type != 0x0800 && type != 0x86dd) return 0;
            int address = offset + (type == 0x0800 ? 12 : 8);
            int addressLength = type == 0x0800 ? 4 : 16;
            int end = offset + (type == 0x0800 ? 20 : 40);
            if (bytes.Length < end) return 0;
            if (type == 0x0800 && bytes[offset + 9] == 17) {
                int udp = offset + (bytes[offset] & 15) * 4;
                if (udp >= end && bytes.Length >= udp + 8 && Number(bytes, udp) == 68 && Number(bytes, udp + 2) == 67) return bytes.Length;
            }
            // Ordinary traffic is reduced to its Ethernet and IP headers before it leaves the helper.
            string key = Convert.ToBase64String(bytes, 6, 6) + Convert.ToBase64String(bytes, address, addressLength);
            long now = clock.ElapsedMilliseconds;
            long previous;
            if (observed.TryGetValue(key, out previous) && now - previous < 15000) return 0;
            if (observed.Count >= 3000) observed.Clear();
            observed[key] = now;
            return end;
        }

        public bool Send(byte[] bytes) {
            lock (access) return running && pcap_sendpacket(handle, bytes, bytes.Length) == 0;
        }

        public void Close() {
            running = false;
            reader.Join();
            pcap_close(handle);
        }
    }
}
