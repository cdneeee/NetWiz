namespace NetWiz {
    using System;
    using System.ComponentModel;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text.RegularExpressions;

    // Select a compatible driver from one installed INF for one PCI network device.
    // DiInstallDevice operates on the device instance, including when its siblings use the same hardware ID.
    public static class GuestNetworkDriver {
        [StructLayout(LayoutKind.Sequential)]
        private struct Device {
            public uint Size;
            public Guid Class;
            public uint DevInst;
            public UIntPtr Reserved;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct InstallParams {
            public uint Size, Flags, FlagsEx;
            public IntPtr Parent, Handler, Context, Queue;
            public UIntPtr ClassReserved;
            public uint Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string DriverPath;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Driver {
            public uint Size, Type;
            public UIntPtr Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Description;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Manufacturer;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Provider;
            public System.Runtime.InteropServices.ComTypes.FILETIME Date;
            public uint VersionLow, VersionHigh;
        }

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern IntPtr SetupDiCreateDeviceInfoList(IntPtr deviceClass, IntPtr parent);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiOpenDeviceInfo(IntPtr set, string instance, IntPtr parent, uint flags, ref Device device);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiGetDeviceInstallParams(IntPtr set, ref Device device, ref InstallParams parameters);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiSetDeviceInstallParams(IntPtr set, ref Device device, ref InstallParams parameters);
        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiBuildDriverInfoList(IntPtr set, ref Device device, uint type);
        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiEnumDriverInfo(IntPtr set, ref Device device, uint type, uint index, ref Driver driver);
        [DllImport("newdev.dll", SetLastError = true)]
        private static extern bool DiInstallDevice(IntPtr parent, IntPtr set, ref Device device, ref Driver driver, uint flags, out bool reboot);
        [DllImport("setupapi.dll")]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
        [DllImport("cfgmgr32.dll")]
        private static extern uint CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, uint flags);

        private static void Check(bool ok) {
            if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        public static bool Compatible(string instance, string inf, string version, string provider) {
            bool reboot;
            return Select(instance, inf, version, provider, false, out reboot);
        }

        public static bool Restore(string instance, string inf, string version, string provider) {
            bool reboot;
            if (!Select(instance, inf, version, provider, true, out reboot))
                throw new InvalidOperationException("Windows could not confirm a compatible driver from the installed package.");
            return reboot;
        }

        private static bool Select(string instance, string inf, string version, string provider, bool install, out bool reboot) {
            reboot = false;
            if (!instance.StartsWith(@"PCI\", StringComparison.OrdinalIgnoreCase) ||
                !Regex.IsMatch(inf, @"\A[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.inf\z"))
                throw new ArgumentException("Invalid Windows network driver.");
            var set = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
            if (set == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                var device = new Device { Size = (uint)Marshal.SizeOf(typeof(Device)) };
                Check(SetupDiOpenDeviceInfo(set, instance, IntPtr.Zero, 0, ref device));
                if (device.Class != new Guid("4d36e972-e325-11ce-bfc1-08002be10318"))
                    throw new InvalidOperationException("The device is no longer a Windows network controller.");
                var parameters = new InstallParams { Size = (uint)Marshal.SizeOf(typeof(InstallParams)) };
                Check(SetupDiGetDeviceInstallParams(set, ref device, ref parameters));
                parameters.Flags |= 0x00010000 | 0x00800000; // DI_ENUMSINGLEINF | DI_QUIETINSTALL
                parameters.DriverPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", inf);
                Check(SetupDiSetDeviceInstallParams(set, ref device, ref parameters));
                const uint compatible = 2;
                Check(SetupDiBuildDriverInfoList(set, ref device, compatible));
                var wanted = new Version(version);
                var driver = new Driver { Size = (uint)Marshal.SizeOf(typeof(Driver)) };
                for (uint i = 0; SetupDiEnumDriverInfo(set, ref device, compatible, i, ref driver); i++) {
                    ulong v = ((ulong)driver.VersionHigh << 32) | driver.VersionLow;
                    var actual = new Version((int)(v >> 48), (int)((v >> 32) & 65535), (int)((v >> 16) & 65535), (int)(v & 65535));
                    if (!actual.Equals(wanted) || !String.Equals(driver.Provider, provider, StringComparison.OrdinalIgnoreCase)) continue;
                    if (install) {
                        uint status, problem;
                        if (CM_Get_DevNode_Status(out status, out problem, device.DevInst, 0) != 0 || problem != 10)
                            throw new InvalidOperationException("The device no longer reports Code 10. Check again.");
                        Check(DiInstallDevice(IntPtr.Zero, set, ref device, ref driver, 0, out reboot));
                    }
                    return true;
                }
                return false;
            } finally { SetupDiDestroyDeviceInfoList(set); }
        }
    }
}
