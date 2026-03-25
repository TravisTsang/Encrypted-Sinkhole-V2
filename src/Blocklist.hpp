#pragma once
#include <string>
#include <unordered_set>
#include <fstream>
#include <iostream>

class Blocklist 
{
    public:
        void load(const std::string& filepath) 
        {
            std::ifstream file(filepath);
            std::string line;
            while (std::getline(file, line)) 
            {
                if (!line.empty() && line[0] != '#')
                    domains.insert(line);
            }
            std::cout << "[*] Loaded " << domains.size() << " blocked domains.\n";
        }

        bool isBlocked(const std::string& hostname) const 
        {
            if (domains.count(hostname) > 0) 
            {
                return true;
            }
            for (const auto& domain : domains) 
            {
                if (hostname.length() >= domain.length()) 
                {
                    if (hostname.compare(hostname.length() - domain.length(), domain.length(), domain) == 0) 
                    {
                        if (hostname.length() == domain.length() || 
                            hostname[hostname.length() - domain.length() - 1] == '.') 
                            {
                            return true;
                        }
                    }
                }
            }
            return false;
        }

        void reload(const std::string& filepath) 
        {
            domains.clear();
            load(filepath);
        }

    private:
        std::unordered_set<std::string> domains;
};