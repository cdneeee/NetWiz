using System;
using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

public static class NetWizArp {
    [StructLayout(LayoutKind.Sequential)]
    struct SockAddrInet {
        public ushort Family;
        public ushort Port;
        public uint Addr;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 20)] public byte[] Pad;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct MibIpNetRow2 {
        public SockAddrInet Address;
        public uint InterfaceIndex;
        public ulong InterfaceLuid;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] PhysicalAddress;
        public uint PhysicalAddressLength;
        public uint State;
        public byte Flags;
        public uint ReachabilityTime;
    }

    [DllImport("iphlpapi.dll")]
    static extern int ResolveIpNetEntry2(ref MibIpNetRow2 row, IntPtr sourceAddress);

    public static string Resolve(uint ifIndex, string ip) {
        IPAddress addr;
        if (!IPAddress.TryParse(ip, out addr)) return null;
        byte[] b = addr.GetAddressBytes();
        if (b.Length != 4) return null;
        MibIpNetRow2 row = new MibIpNetRow2();
        row.Address.Family = 2;
        row.Address.Addr = BitConverter.ToUInt32(b, 0);
        row.Address.Pad = new byte[20];
        row.PhysicalAddress = new byte[32];
        row.InterfaceIndex = ifIndex;
        int rc = ResolveIpNetEntry2(ref row, IntPtr.Zero);
        if (rc != 0 || row.PhysicalAddressLength != 6) return null;
        string mac = BitConverter.ToString(row.PhysicalAddress, 0, 6);
        if (mac == "00-00-00-00-00-00" || mac == "FF-FF-FF-FF-FF-FF") return null;
        return mac;
    }

    // Each item is "<ifIndex> <ip>"; each hit comes back as "<ifIndex> <ip> <mac>".
    public static string[] Sweep(string[] items, int threads) {
        ConcurrentQueue<string> queue = new ConcurrentQueue<string>(items);
        ConcurrentBag<string> found = new ConcurrentBag<string>();
        if (threads < 1) threads = 1;
        if (threads > items.Length) threads = items.Length;
        Thread[] pool = new Thread[threads];
        for (int i = 0; i < threads; i++) {
            pool[i] = new Thread(delegate() {
                string item;
                while (queue.TryDequeue(out item)) {
                    string[] parts = item.Split(' ');
                    uint ifIndex;
                    if (parts.Length != 2 || !uint.TryParse(parts[0], out ifIndex)) continue;
                    string mac = Resolve(ifIndex, parts[1]);
                    if (mac != null) found.Add(item + " " + mac);
                }
            }, 128 * 1024);
            pool[i].IsBackground = true;
            pool[i].Start();
        }
        foreach (Thread t in pool) t.Join();
        return found.ToArray();
    }
}
