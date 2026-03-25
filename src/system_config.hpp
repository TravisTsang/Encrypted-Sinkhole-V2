#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <iostream>

class SystemConfig {
public:
    SystemConfig() : dohWasEnabled(true) {}

    void apply() {
        std::cout << "[*] Saving current DNS settings...\n";
        saveCurrentState();

        // Register 127.0.0.1 as a known DoH server with our local endpoint.
        // This tells Windows to use https://127.0.0.1/dns-query for DoH queries.
        std::cout << "[*] Registering local DoH server...\n";
        runCommand("netsh dns add encryption server=127.0.0.1 "
                   "dohtemplate=https://127.0.0.1/dns-query autoupgrade=no udpfallback=no");
        runCommand("netsh dns add encryption server=::1 "
                   "dohtemplate=https://127.0.0.1/dns-query autoupgrade=no udpfallback=no");

        // Enable DoH (2 = auto-upgrade when server supports it)
        std::cout << "[*] Enabling DoH...\n";
        setDoHRegistry(2);

        // Point all adapters to 127.0.0.1 so queries go through our proxy
        std::cout << "[*] Pointing DNS to 127.0.0.1 on all adapters...\n";
        for (const auto& adapter : activeAdapters)
            setDNSOnAdapter(adapter, "127.0.0.1");

        std::cout << "[*] Flushing DNS cache...\n";
        runCommand("ipconfig /flushdns");
    }

    void restore() {
        std::cout << "[*] Restoring original DNS settings...\n";
        for (const auto& adapter : activeAdapters) {
            auto it = originalDNS.find(adapter);
            if (it != originalDNS.end() && !it->second.empty())
                setDNSOnAdapter(adapter, it->second);
            else
                resetDNSOnAdapter(adapter);
        }

        // Remove our local DoH server registration
        std::cout << "[*] Removing local DoH server registration...\n";
        runCommand("netsh dns delete encryption server=127.0.0.1");
        runCommand("netsh dns delete encryption server=::1");

        // Restore original DoH registry value
        std::cout << "[*] Restoring DoH registry setting...\n";
        setDoHRegistry(dohWasEnabled ? 2 : 0);

        std::cout << "[*] Flushing DNS cache...\n";
        runCommand("ipconfig /flushdns");

        std::cout << "[*] DNS settings restored.\n";
    }

private:
    std::vector<std::string>           activeAdapters;
    std::map<std::string, std::string> originalDNS;
    bool                               dohWasEnabled;

    void saveCurrentState() {
        // Read current EnableAutoDoh registry value
        HKEY key;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                0, KEY_READ, &key) == ERROR_SUCCESS) {
            DWORD value = 2, size = sizeof(value);
            RegQueryValueExA(key, "EnableAutoDoh", nullptr, nullptr, (BYTE*)&value, &size);
            dohWasEnabled = (value != 0);
            RegCloseKey(key);
        }

        // Enumerate connected adapters
        FILE* pipe = _popen("netsh interface ipv4 show interfaces", "r");
        if (!pipe) return;
        char buf[512];
        bool pastHeader = false;
        while (fgets(buf, sizeof(buf), pipe)) {
            std::string line(buf);
            if (!pastHeader) { if (line.find("---") != std::string::npos) pastHeader = true; continue; }
            if (line.find("connected") != std::string::npos) {
                auto pos = line.find("connected");
                if (pos != std::string::npos) {
                    std::string name = line.substr(pos + 9);
                    auto s = name.find_first_not_of(" \t");
                    auto e = name.find_last_not_of(" \t\r\n");
                    if (s != std::string::npos) name = name.substr(s, e - s + 1);
                    if (!name.empty()) activeAdapters.push_back(name);
                }
            }
        }
        _pclose(pipe);

        for (const auto& adapter : activeAdapters) {
            std::string dns = getCurrentDNS(adapter);
            originalDNS[adapter] = dns;
            std::cout << "[*] Adapter \"" << adapter << "\" DNS: "
                      << (dns.empty() ? "automatic (DHCP)" : dns) << "\n";
        }

        if (activeAdapters.empty())
            std::cerr << "[!] No connected adapters found\n";
    }

    std::string getCurrentDNS(const std::string& adapter) {
        std::string cmd = "netsh interface ipv4 show dnsservers \"" + adapter + "\"";
        FILE* pipe = _popen(cmd.c_str(), "r");
        if (!pipe) return "";
        char buf[256]; std::string dns;
        while (fgets(buf, sizeof(buf), pipe)) {
            std::string line(buf);
            size_t colon = line.find(':');
            std::string part = (colon != std::string::npos) ? line.substr(colon + 1) : line;
            auto s = part.find_first_not_of(" \t\r\n");
            auto e = part.find_last_not_of(" \t\r\n");
            if (s == std::string::npos) continue;
            part = part.substr(s, e - s + 1);
            if (!part.empty() && isdigit(part[0]) && part != "127.0.0.1") { dns = part; break; }
        }
        _pclose(pipe);
        return dns;
    }

    void setDoHRegistry(DWORD value) {
        HKEY key;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
            std::cerr << "[!] Failed to open DNS registry key\n"; return;
        }
        RegSetValueExA(key, "EnableAutoDoh", 0, REG_DWORD, (const BYTE*)&value, sizeof(value));
        RegCloseKey(key);
        runCommand("ipconfig /flushdns");
    }

    void setDNSOnAdapter(const std::string& adapter, const std::string& ip) {
        std::string cmd4 = "netsh interface ipv4 set dnsservers \"" + adapter + "\" static " + ip + " primary validate=no";
        std::string cmd6 = "netsh interface ipv6 set dnsservers \"" + adapter + "\" static ::1 primary validate=no";
        std::cout << "[*]   \"" << adapter << "\" → " << ip << "\n";
        runCommand(cmd4);
        runCommand(cmd6);
    }

    void resetDNSOnAdapter(const std::string& adapter) {
        runCommand("netsh interface ipv4 set dnsservers \"" + adapter + "\" source=dhcp");
        runCommand("netsh interface ipv6 set dnsservers \"" + adapter + "\" source=dhcp");
    }

    void runCommand(const std::string& cmd) {
        int ret = system(cmd.c_str());
        if (ret != 0) std::cerr << "[!] Command failed (exit " << ret << "): " << cmd << "\n";
    }
};
