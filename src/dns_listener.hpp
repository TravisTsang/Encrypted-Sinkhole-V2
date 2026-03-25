#pragma once
#include "blocklist.hpp"
#include "doh_forwarder.hpp"
#include "thread_pool.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <ldns/ldns.h>
#include <iostream>
#include <vector>
#include <stdexcept>

class DNSListener {
    public:
        DNSListener(int port, Blocklist& bl, DoHForwarder& fwd, ThreadPool& pool)
            : port(port), blocklist(bl), forwarder(fwd), pool(pool), sock(INVALID_SOCKET) 
        {
            WSADATA wsa;
            if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
            {
                throw std::runtime_error("WSAStartup failed");
            }
        }

        ~DNSListener() 
        {
            if (sock != INVALID_SOCKET)
            {    
                closesocket(sock);
            }
            WSACleanup();
        }

        void run(volatile bool& running) 
        {
            sock = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
            if (sock == INVALID_SOCKET) 
            {
                throw std::runtime_error("Socket creation failed: " + std::to_string(WSAGetLastError()));
            }
            int no = 0;
            if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, (char*)&no, sizeof(no)) == SOCKET_ERROR) 
            {
                throw std::runtime_error("Dual-stack mode failed: " + std::to_string(WSAGetLastError()));
            }

            DWORD timeout = 500;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_addr = in6addr_any; 
            addr.sin6_port = htons(port);

            if (bind(sock, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) 
            {
                throw std::runtime_error("Bind failed on port " + std::to_string(port) + ". Error: " + std::to_string(WSAGetLastError()));
            }

            std::cout << "[*] Listening for IPv4 and IPv6 traffic on port " << port << "\n";
            while (running) 
            {
                sockaddr_storage clientAddr{};
                int clientLen = sizeof(clientAddr);
                uint8_t buffer[512];
                int bytesRead = recvfrom(sock, (char*)buffer, sizeof(buffer), 0, (sockaddr*)&clientAddr, &clientLen);
                if (bytesRead == SOCKET_ERROR) 
                {
                    int err = WSAGetLastError();
                    if (err == WSAETIMEDOUT || err == 10054) continue;
                    std::cerr << "[!] recvfrom error: " << err << "\n";
                    continue;
                }

                std::vector<uint8_t> packet(buffer, buffer + bytesRead);
                pool.enqueue([this, packet, clientAddr, clientLen](){processPacket(packet, clientAddr, clientLen);});
            }
        }

    private:
        void processPacket(std::vector<uint8_t> buffer, sockaddr_storage client, int addrLen) 
        {
            ldns_pkt* query = nullptr;
            if (ldns_wire2pkt(&query, buffer.data(), buffer.size()) != LDNS_STATUS_OK) 
            {
                return;
            }

            uint16_t txID = ldns_pkt_id(query);
            ldns_rr_list* questions = ldns_pkt_question(query);
            
            if (ldns_rr_list_rr_count(questions) > 0) 
            {
                ldns_rr* question = ldns_rr_list_rr(questions, 0);
                ldns_rdf* owner = ldns_rr_owner(question);
                char* nameStr = ldns_rdf2str(owner);
                
                if (nameStr) 
                {
                    std::string hostname(nameStr);
                    if (!hostname.empty() && hostname.back() == '.') 
                    {
                        hostname.pop_back();
                    }

                    if (blocklist.isBlocked(hostname)) 
                    {
                        std::cout << "[BLOCKED] " << hostname << "\n";
                        sendNXDOMAIN(client, addrLen, txID, query);
                    } else 
                    {
                        std::cout << "[ALLOWED] " << hostname << "\n";
                        try 
                        {
                            std::vector<uint8_t> response = forwarder.forward(buffer);
                            if (!response.empty()) 
                            {
                                sendRaw(client, addrLen, response.data(), response.size());
                            }
                        } 
                        catch (const std::exception& e) 
                        {
                            std::cerr << "[!] Forwarding error: " << e.what() << "\n";
                        }
                    }
                    LDNS_FREE(nameStr);
                }
            }
            ldns_pkt_free(query);
        }

        void sendRaw(const sockaddr_storage& client, int addrLen, const uint8_t* data, size_t len) 
        {
            int sent = sendto(sock, (const char*)data, (int)len, 0, (const sockaddr*)&client, addrLen);
            if (sent == SOCKET_ERROR) 
            {
                int err = WSAGetLastError();
                if (err != 10054) 
                {
                    std::cerr << "[!] sendto failed: " << err << "\n";
                }
            }
        }

        void sendNXDOMAIN(const sockaddr_storage& client, int addrLen, uint16_t txID, ldns_pkt* query) 
        {
            ldns_pkt* response = ldns_pkt_new();
            ldns_pkt_set_id(response, txID);
            ldns_pkt_set_qr(response, true);
            ldns_pkt_set_aa(response, true);
            ldns_pkt_set_rd(response, true);
            ldns_pkt_set_ra(response, false);
            ldns_pkt_set_rcode(response, LDNS_RCODE_NXDOMAIN);

            ldns_rr_list* questions = ldns_pkt_question(query);
            ldns_pkt_set_question(response, ldns_rr_list_clone(questions));
            ldns_pkt_set_qdcount(response, ldns_rr_list_rr_count(questions));

            uint8_t* wire = nullptr;
            size_t wireLen = 0;
            if (ldns_pkt2wire(&wire, response, &wireLen) == LDNS_STATUS_OK) 
            {
                sendRaw(client, addrLen, wire, wireLen);
                LDNS_FREE(wire);
            }
            ldns_pkt_free(response);
        }

        int port;
        Blocklist& blocklist;
        DoHForwarder& forwarder;
        ThreadPool& pool;
        SOCKET sock;
};