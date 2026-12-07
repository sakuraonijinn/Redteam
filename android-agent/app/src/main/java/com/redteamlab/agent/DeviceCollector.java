package com.redteamlab.agent;

import android.Manifest;
import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Environment;
import android.os.SystemClock;
import android.telephony.TelephonyManager;
import android.provider.Settings;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Enumeration;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.TimeUnit;

/**
 * Collects a bounded device posture snapshot and turns risky signals into
 * findings that the lab's androidplug can ingest.
 */
public final class DeviceCollector {
    private static final String TAG = "RTLAgent";
    private static final String[] ROOT_PATHS = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/vendor/bin/su",
            "/system/sd/xbin/su", "/data/local/bin/su", "/data/local/xbin/su",
            "/data/adb/magisk", "/data/local/tmp/frida-server", "/magisk"
    };
    private static final String[] ROOT_APPS = {
            "topjohnwu.magisk", "com.topjohnwu.magisk", "io.github.vvb2060.magisk",
            "eu.chainfire.supersu", "com.noshufou.android.su", "com.saurik.substrate",
            "de.robv.android.xposed.installer", "org.lsposed.manager"
    };

    private DeviceCollector() {
    }

    public static final class Snapshot {
        final JSONObject checkin;
        final JSONObject result;
        final String summary;

        Snapshot(JSONObject checkin, JSONObject result, String summary) {
            this.checkin = checkin;
            this.result = result;
            this.summary = summary;
        }
    }

    public static Snapshot collect(Context context, AgentConfig config) throws Exception {
        String deviceId = config.deviceId();
        JSONObject meta = new JSONObject();
        JSONObject root = new JSONObject();
        JSONObject emulator = new JSONObject();
        JSONArray apps = new JSONArray();
        JSONArray findings = new JSONArray();

        SimpleDateFormat iso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        iso.setTimeZone(TimeZone.getTimeZone("UTC"));

        put(meta, "agent_version", AgentConfig.version());
        put(meta, "device_id", deviceId);
        put(meta, "collected_at", iso.format(new Date()));
        put(meta, "uptime_ms", SystemClock.elapsedRealtime());
        put(meta, "timezone", TimeZone.getDefault().getID());
        put(meta, "locale", Locale.getDefault().toLanguageTag());

        put(meta, "brand", Build.BRAND);
        put(meta, "device", Build.DEVICE);
        put(meta, "manufacturer", Build.MANUFACTURER);
        put(meta, "model", Build.MODEL);
        put(meta, "product", Build.PRODUCT);
        put(meta, "board", Build.BOARD);
        put(meta, "bootloader", Build.BOOTLOADER);
        put(meta, "hardware", Build.HARDWARE);
        put(meta, "fingerprint", Build.FINGERPRINT);
        put(meta, "tags", Build.TAGS);
        put(meta, "type", Build.TYPE);
        put(meta, "display", Build.DISPLAY);
        put(meta, "incremental", Build.VERSION.INCREMENTAL);
        put(meta, "build_id", Build.ID);
        put(meta, "radio", Build.RADIO);
        put(meta, "release", Build.VERSION.RELEASE);
        put(meta, "codename", Build.VERSION.CODENAME);
        put(meta, "sdk_int", Build.VERSION.SDK_INT);
        put(meta, "security_patch", Build.VERSION.SECURITY_PATCH);
        put(meta, "abis", stringArray(Build.SUPPORTED_ABIS));
        addBattery(context, meta);
        addStorageAndMemory(context, meta);

        CollectedApps collectedApps = config.collectApps()
                ? collectApps(context, config.maxApps())
                : new CollectedApps(0, apps);
        put(meta, "app_count", collectedApps.total);
        put(meta, "app_inventory_enabled", config.collectApps());
        put(meta, "app_inventory_truncated", collectedApps.total > config.maxApps());

        if (config.collectNetwork()) addNetwork(context, meta);
        if (config.collectSecurity()) {
            addSecuritySettings(context, meta);
            collectRoot(context, collectedApps, root);
            collectEmulator(emulator);
            addPostureFindings(findings, meta, root, emulator, deviceId);
        } else {
            put(root, "collected", false);
            put(emulator, "collected", false);
        }

        String scanId = "android-" + deviceId + "-" + System.currentTimeMillis();
        JSONObject checkin = new JSONObject()
                .put("device_id", deviceId)
                .put("apps", collectedApps.data)
                .put("root", root)
                .put("emulator", emulator)
                .put("meta", meta);

        JSONObject result = new JSONObject()
                .put("device_id", deviceId)
                .put("scan_id", scanId)
                .put("findings", findings);
        String engagementId = config.engagementId();
        if (!engagementId.isEmpty()) result.put("engagement_id", engagementId);

        String summary = "apps=" + collectedApps.total
                + " root=" + (root.optBoolean("risk", false) ? "yes" : "no")
                + " emulator=" + (emulator.optBoolean("risk", false) ? "yes" : "no")
                + " findings=" + findings.length();
        return new Snapshot(checkin, result, summary);
    }

    private static final class CollectedApps {
        final int total;
        final JSONArray data;

        CollectedApps(int total, JSONArray data) {
            this.total = total;
            this.data = data;
        }
    }

    private static CollectedApps collectApps(Context context, int limit) throws Exception {
        PackageManager pm = context.getPackageManager();
        java.util.List<PackageInfo> packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        JSONArray out = new JSONArray();
        int total = packages.size();
        for (PackageInfo pi : packages) {
            if (out.length() >= limit) break;
            ApplicationInfo ai = pi.applicationInfo;
            String label = ai == null ? pi.packageName : pm.getApplicationLabel(ai).toString();
            JSONObject app = new JSONObject()
                    .put("package", pi.packageName)
                    .put("label", label)
                    .put("version_name", pi.versionName == null ? "" : pi.versionName)
                    .put("version_code", pi.versionCode)
                    .put("installer", pm.getInstallerPackageName(pi.packageName) == null
                            ? "" : pm.getInstallerPackageName(pi.packageName))
                    .put("system", ai != null && (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0)
                    .put("debuggable", ai != null && (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0)
                    .put("target_sdk", ai == null ? 0 : ai.targetSdkVersion)
                    .put("first_install", pi.firstInstallTime)
                    .put("last_update", pi.lastUpdateTime)
                    .put("permissions", boundedPermissions(pi.requestedPermissions, 30));
            out.put(app);
        }
        return new CollectedApps(total, out);
    }

    private static JSONArray boundedPermissions(String[] permissions, int limit) {
        JSONArray out = new JSONArray();
        if (permissions == null) return out;
        for (String permission : permissions) {
            if (out.length() >= limit) break;
            out.put(permission);
        }
        return out;
    }

    private static void addBattery(Context context, JSONObject meta) throws Exception {
        IntentFilter filter = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
        Intent battery = context.registerReceiver(null, filter);
        if (battery == null) return;
        JSONObject b = new JSONObject()
                .put("level", battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1))
                .put("scale", battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1))
                .put("status", battery.getIntExtra(BatteryManager.EXTRA_STATUS, -1))
                .put("plugged", battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1))
                .put("health", battery.getIntExtra(BatteryManager.EXTRA_HEALTH, -1))
                .put("voltage_mv", battery.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1))
                .put("temperature_c", battery.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) / 10.0)
                .put("technology", battery.getStringExtra(BatteryManager.EXTRA_TECHNOLOGY) == null
                        ? "" : battery.getStringExtra(BatteryManager.EXTRA_TECHNOLOGY));
        put(meta, "battery", b);
    }

    private static void addStorageAndMemory(Context context, JSONObject meta) throws Exception {
        android.os.StatFs stat = new android.os.StatFs(Environment.getDataDirectory().getPath());
        JSONObject storage = new JSONObject()
                .put("total_bytes", stat.getTotalBytes())
                .put("free_bytes", stat.getAvailableBytes());
        put(meta, "storage", storage);

        ActivityManager am = (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {
            ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
            am.getMemoryInfo(info);
            JSONObject memory = new JSONObject()
                    .put("total_bytes", info.totalMem)
                    .put("available_bytes", info.availMem)
                    .put("threshold_bytes", info.threshold)
                    .put("low_memory", info.lowMemory);
            put(meta, "memory", memory);
        }
    }

    private static void addNetwork(Context context, JSONObject meta) throws Exception {
        JSONObject network = new JSONObject();
        ConnectivityManager cm = (ConnectivityManager)
                context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null) {
            Network active = cm.getActiveNetwork();
            JSONArray transports = new JSONArray();
            if (active != null) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                if (caps != null) {
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) transports.put("wifi");
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) transports.put("cellular");
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) transports.put("ethernet");
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) transports.put("bluetooth");
                    if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) transports.put("vpn");
                    put(network, "internet", caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET));
                    put(network, "validated", caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
                }
                LinkProperties link = cm.getLinkProperties(active);
                if (link != null) {
                    java.util.Collection<android.net.LinkAddress> addresses = link.getLinkAddresses();
                    if (!addresses.isEmpty()) {
                        put(network, "link_address",
                                addresses.iterator().next().getAddress().getHostAddress());
                    }
                }
            }
            put(network, "transports", transports);
        }
        put(network, "addresses", localAddresses(12));

        WifiManager wifi = (WifiManager) context.getApplicationContext()
                .getSystemService(Context.WIFI_SERVICE);
        if (wifi != null) {
            boolean allowed = hasPermission(context, Manifest.permission.ACCESS_FINE_LOCATION);
            try {
                WifiInfo info = wifi.getConnectionInfo();
                JSONObject w = new JSONObject()
                        .put("enabled", wifi.isWifiEnabled())
                        .put("ssid", allowed && info != null ? clean(info.getSSID()) : "")
                        .put("bssid", allowed && info != null ? clean(info.getBSSID()) : "")
                        .put("rssi_dbm", info == null ? 0 : info.getRssi())
                        .put("link_speed_mbps", info == null ? 0 : info.getLinkSpeed())
                        .put("location_permission_granted", allowed);
                put(network, "wifi", w);
            } catch (Exception ignored) {
                put(network, "wifi", new JSONObject().put("error", "unavailable"));
            }
        }

        if (hasPermission(context, Manifest.permission.READ_PHONE_STATE)) {
            try {
                TelephonyManager telephony = (TelephonyManager)
                        context.getSystemService(Context.TELEPHONY_SERVICE);
                if (telephony != null) {
                    JSONObject cell = new JSONObject()
                            .put("phone_type", telephony.getPhoneType())
                            .put("network_operator", telephony.getNetworkOperatorName() == null
                                    ? "" : telephony.getNetworkOperatorName())
                            .put("sim_operator", telephony.getSimOperatorName() == null
                                    ? "" : telephony.getSimOperatorName())
                            .put("sim_state", telephony.getSimState());
                    put(network, "cellular", cell);
                }
            } catch (Exception ignored) {
                // Telephony is optional; the payload stays valid without it.
            }
        }
        put(meta, "network", network);
    }

    private static JSONArray localAddresses(int limit) {
        JSONArray out = new JSONArray();
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements() && out.length() < limit) {
                NetworkInterface nic = interfaces.nextElement();
                if (nic.isLoopback() || !nic.isUp()) continue;
                Enumeration<InetAddress> addresses = nic.getInetAddresses();
                while (addresses.hasMoreElements() && out.length() < limit) {
                    InetAddress address = addresses.nextElement();
                    if (address instanceof Inet4Address || address instanceof Inet6Address) {
                        if (!address.isLoopbackAddress() && !address.isLinkLocalAddress()) {
                            out.put(address.getHostAddress());
                        }
                    }
                }
            }
        } catch (Exception ignored) {
            // Network interfaces can disappear during enumeration.
        }
        return out;
    }

    private static void addSecuritySettings(Context context, JSONObject meta) throws Exception {
        JSONObject settings = new JSONObject();
        settings.put("adb_enabled", settingInt(context, Settings.Global.ADB_ENABLED, 0));
        settings.put("development_settings_enabled",
                settingInt(context, "development_settings_enabled", 0));
        settings.put("unknown_sources", settingInt(context, "install_non_market_apps", 0));

        KeyguardManager keyguard = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
        if (keyguard != null) {
            settings.put("device_secure", keyguard.isDeviceSecure());
            settings.put("keyguard_locked", keyguard.isKeyguardLocked());
        }
        DevicePolicyManager dpm = (DevicePolicyManager)
                context.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm != null) {
            int adminCount = -1;
            try {
                java.util.List<ComponentName> admins = dpm.getActiveAdmins();
                adminCount = admins == null ? 0 : admins.size();
            } catch (SecurityException ignored) {
                // Only device/profile owners can query this on some builds.
            }
            settings.put("active_device_admins", adminCount);
        }
        PackageManager pm = context.getPackageManager();
        settings.put("fingerprint_hardware", pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT));
        settings.put("face_hardware", pm.hasSystemFeature(PackageManager.FEATURE_FACE));
        settings.put("iris_hardware", pm.hasSystemFeature(PackageManager.FEATURE_IRIS));
        settings.put("nfc_hardware", pm.hasSystemFeature(PackageManager.FEATURE_NFC));
        settings.put("debugger_connected", android.os.Debug.isDebuggerConnected());
        put(meta, "security_settings", settings);
    }

    private static void collectRoot(Context context, CollectedApps apps, JSONObject root) throws Exception {
        root.put("collected", true);
        JSONArray suFiles = new JSONArray();
        for (String path : ROOT_PATHS) {
            if (exists(path)) suFiles.put(path);
        }
        root.put("su_paths", suFiles);

        String whichSu = command("command -v su");
        String whichBusybox = command("command -v busybox");
        String debuggable = property("ro.debuggable");
        String secure = property("ro.secure");
        String selinux = property("ro.build.selinux");
        String enforce = command("getenforce");
        String mounts = readFile("/proc/self/mounts", 4096);
        root.put("su_in_path", whichSu);
        root.put("busybox_in_path", whichBusybox);
        root.put("ro_debuggable", debuggable);
        root.put("ro_secure", secure);
        root.put("selinux_build", selinux);
        root.put("selinux_enforce", enforce);
        root.put("test_keys", Build.TAGS != null && Build.TAGS.contains("test-keys"));
        root.put("magisk_mount", mounts.toLowerCase(Locale.US).contains("magisk"));

        JSONArray managementApps = new JSONArray();
        PackageManager pm = context.getPackageManager();
        for (String pkg : ROOT_APPS) {
            try {
                pm.getPackageInfo(pkg, 0);
                managementApps.put(pkg);
            } catch (PackageManager.NameNotFoundException ignored) {
                // Not installed.
            }
        }
        root.put("management_apps", managementApps);

        boolean risk = suFiles.length() > 0 || !whichSu.isEmpty() || managementApps.length() > 0
                || "1".equals(debuggable) || "0".equals(secure)
                || "permissive".equalsIgnoreCase(enforce)
                || "1".equals(selinux)
                || root.getBoolean("test_keys")
                || root.getBoolean("magisk_mount");
        root.put("risk", risk);
    }

    private static void collectEmulator(JSONObject emulator) throws Exception {
        String fingerprint = Build.FINGERPRINT == null ? "" : Build.FINGERPRINT.toLowerCase(Locale.US);
        String model = Build.MODEL == null ? "" : Build.MODEL.toLowerCase(Locale.US);
        String manufacturer = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.toLowerCase(Locale.US);
        String hardware = Build.HARDWARE == null ? "" : Build.HARDWARE.toLowerCase(Locale.US);
        String product = Build.PRODUCT == null ? "" : Build.PRODUCT.toLowerCase(Locale.US);
        String qemu = property("ro.kernel.qemu");

        boolean avd = fingerprint.startsWith("generic") || model.contains("sdk")
                || model.contains("emulator") || product.contains("sdk");
        boolean goldfish = hardware.contains("goldfish") || hardware.contains("ranchu")
                || manufacturer.contains("generic");
        String vendor = "";
        if (model.contains("bluestacks") || manufacturer.contains("bluestacks")) vendor = "bluestacks";
        else if (model.contains("nox") || manufacturer.contains("nox")) vendor = "nox";
        else if (model.contains("ldplayer") || manufacturer.contains("ldplayer")) vendor = "ldplayer";
        else if (model.contains("mumu") || manufacturer.contains("mumu")) vendor = "mumu";

        emulator.put("collected", true);
        emulator.put("avd", avd);
        emulator.put("goldfish_or_ranchu", goldfish);
        emulator.put("qemu_property", qemu);
        emulator.put("vendor", vendor);
        emulator.put("risk", avd || goldfish || "1".equals(qemu) || !vendor.isEmpty());
    }

    private static void addPostureFindings(JSONArray findings, JSONObject meta, JSONObject root,
                                           JSONObject emulator, String deviceId) throws Exception {
        JSONObject settings = meta.optJSONObject("security_settings");
        boolean adb = settings != null && settings.optBoolean("adb_enabled", false);
        boolean development = settings != null && settings.optBoolean("development_settings_enabled", false);
        boolean unknownSources = settings != null && settings.optBoolean("unknown_sources", false);
        boolean deviceSecure = settings == null || settings.optBoolean("device_secure", true);

        if (root.optBoolean("risk", false)) {
            addFinding(findings, "high", "root-signal", "device:" + deviceId,
                    "Root or instrumentation signals present: " + root.toString(),
                    "source", "android-agent", "root", root);
        }
        if (adb || development) {
            addFinding(findings, adb ? "high" : "medium", "exposed-debug-port", "device:" + deviceId,
                    "ADB debugging=" + adb + ", developer options=" + development,
                    "adb", adb, "developer_options", development);
        }
        if (unknownSources) {
            addFinding(findings, "medium", "insecure-settings", "device:" + deviceId,
                    "Installation from unknown sources is enabled",
                    "unknown_sources", true);
        }
        if (!deviceSecure) {
            addFinding(findings, "high", "missing-screen-lock", "device:" + deviceId,
                    "No secure screen lock configured",
                    "device_secure", false);
        }
        int patchAge = patchAgeDays();
        put(meta, "security_patch_age_days", patchAge);
        if (patchAge >= 365) {
            addFinding(findings, patchAge >= 730 ? "high" : "medium", "drift", "device:" + deviceId,
                    "Security patch is " + patchAge + " days old (" + Build.VERSION.SECURITY_PATCH + ")",
                    "age_days", patchAge, "patch", Build.VERSION.SECURITY_PATCH);
        }
        if (root.optBoolean("test_keys", false)) {
            addFinding(findings, "medium", "drift", "device:" + deviceId,
                    "Build is signed with test keys", "tags", Build.TAGS);
        }
        if (emulator.optBoolean("risk", false)) {
            addFinding(findings, "info", "emulator-signal", "device:" + deviceId,
                    "Emulator or virtualized environment signals: " + emulator.toString(),
                    "emulator", emulator);
        }
    }

    private static int patchAgeDays() {
        String patch = Build.VERSION.SECURITY_PATCH;
        if (patch == null || patch.isEmpty()) return -1;
        try {
            SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
            format.setTimeZone(TimeZone.getTimeZone("UTC"));
            long age = System.currentTimeMillis() - format.parse(patch).getTime();
            return (int) Math.max(-1, age / 86_400_000L);
        } catch (Exception ignored) {
            return -1;
        }
    }

    private static void addFinding(JSONArray findings, String severity, String kind, String target,
                                   String evidence, Object... rawPairs) throws Exception {
        JSONObject raw = new JSONObject();
        for (int i = 0; i + 1 < rawPairs.length; i += 2) {
            raw.put(String.valueOf(rawPairs[i]), rawPairs[i + 1]);
        }
        findings.put(new JSONObject()
                .put("severity", severity)
                .put("kind", kind)
                .put("target", target)
                .put("evidence", evidence.substring(0, Math.min(evidence.length(), 500)))
                .put("raw", raw));
    }

    private static int settingInt(Context context, String key, int fallback) {
        try {
            return Settings.Global.getInt(context.getContentResolver(), key, fallback);
        } catch (Exception ignored) {
            return fallback;
        }
    }

    private static boolean hasPermission(Context context, String permission) {
        return context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED;
    }

    private static boolean exists(String path) {
        try {
            return new File(path).exists();
        } catch (Exception ignored) {
            return false;
        }
    }

    private static String property(String key) {
        String output = command("/system/bin/getprop " + key);
        return output.trim();
    }

    private static String command(String shell) {
        return exec("/system/bin/sh", "-c", shell);
    }

    private static String exec(String... command) {
        Process process = null;
        try {
            process = Runtime.getRuntime().exec(command);
            StringBuilder sb = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), java.nio.charset.StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null && sb.length() < 4096) {
                    if (sb.length() > 0) sb.append('\n');
                    sb.append(line);
                }
            }
            if (!process.waitFor(3, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
            return sb.toString().trim();
        } catch (Exception exc) {
            Log.d(TAG, "exec failed for " + Arrays.toString(command) + ": " + exc.getMessage());
            return "";
        } finally {
            if (process != null) process.destroy();
        }
    }

    private static String readFile(String path, int limit) {
        File file = new File(path);
        if (!file.exists()) return "";
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new java.io.FileReader(file))) {
            String line;
            while ((line = reader.readLine()) != null && sb.length() < limit) {
                sb.append(line).append('\n');
            }
        } catch (Exception ignored) {
            return "";
        }
        return sb.toString();
    }

    private static JSONArray stringArray(String[] values) {
        JSONArray out = new JSONArray();
        if (values == null) return out;
        for (String value : values) out.put(value);
        return out;
    }

    private static String clean(String value) {
        if (value == null) return "";
        return value.replace("\"", "").trim();
    }

    private static void put(JSONObject object, String key, Object value) throws Exception {
        if (value == null) {
            object.put(key, "");
        } else {
            object.put(key, value);
        }
    }
}
