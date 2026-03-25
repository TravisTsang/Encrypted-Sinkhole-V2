/*
Program Structure:
    1. Generate self-signed TLS cert, install to Windows Trusted Root
    2. Register https://127.0.0.1/dns-query as the system DoH endpoint
    3. Start HTTPS server — Windows sends encrypted DoH queries here
    4. Decrypt each query, check hostname against blocklist
    5. If blocked → send NXDOMAIN response
    6. If allowed → re-encrypt and forward to upstream DoH server (1.1.1.1)
    7. On exit: remove cert, restore original DNS/DoH settings
*/

#include "doh_server.hpp"
#include "blocklist.hpp"
#include "doh_forwarder.hpp"
#include "thread_pool.hpp"
#include "system_config.hpp"
#include "cert_manager.hpp"

#include <iostream>
#include <csignal>

static volatile bool running = true;
static SystemConfig* g_config = nullptr;

void signalHandler(int) {
    std::cout << "\n[*] Caught shutdown signal...\n";
    running = false;
}

int main() {
    try {
        std::signal(SIGINT,  signalHandler);
        std::signal(SIGTERM, signalHandler);

        const int         DOH_PORT  = 443;  // Standard HTTPS port
        const std::string BLOCKLIST = "blocklist.txt";
        const std::string DOH_URL   = "https://1.1.1.1/dns-query"; // Upstream resolver

        // 1. Generate and install TLS certificate
        CertManager::generateAndInstall();

        // 2. Configure system DoH to point to our local server
        SystemConfig config;
        g_config = &config;
        config.apply();

        // 3. Load blocklist
        std::cout << "[*] Loading blocklist...\n";
        Blocklist blocklist;
        blocklist.load(BLOCKLIST);

        // 4. Initialise upstream DoH forwarder
        std::cout << "[*] Initialising upstream DoH forwarder...\n";
        DoHForwarder forwarder(DOH_URL);

        // 5. Start thread pool
        std::cout << "[*] Starting thread pool...\n";
        ThreadPool pool(4);

        // 6. Start DoH server — blocks here until Ctrl+C
        DoHServer server(DOH_PORT, blocklist, forwarder, pool,
                         CertManager::CERT_FILE, CertManager::KEY_FILE);
        server.run(running);

        // 7. Clean up on exit
        config.restore();
        g_config = nullptr;
        CertManager::removeFromWindowsStore();

        std::cout << "[*] Shutdown complete.\n";

    } catch (const std::exception& e) {
        std::cerr << "\n[FATAL ERROR] " << e.what() << "\n";
        if (g_config) {
            std::cout << "[*] Restoring DNS before exit...\n";
            g_config->restore();
        }
        CertManager::removeFromWindowsStore();
        std::cerr << "Press Enter to exit...\n";
        std::cin.get();
        return 1;
    }

    return 0;
}
