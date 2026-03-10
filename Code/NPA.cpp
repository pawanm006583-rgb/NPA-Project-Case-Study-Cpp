#include <iostream>
#include <vector>
#include <string>
#include <ctime>
#include <cstdlib>
#include <map>
#include <fstream>
using namespace std;

// ---------------- Packet Class ----------------
class Packet {
public:
    int sequenceNumber;
    string sourceIP;
    string destinationIP;
    string protocol;
    int size;
    string timestamp;

    Packet(int seq, string src, string dest, string proto, int sz, string time)
        : sequenceNumber(seq), sourceIP(src), destinationIP(dest),
            protocol(proto), size(sz), timestamp(time) {}

    void display() {
        cout << "Seq: " << sequenceNumber
                << " | Src: " << sourceIP
                << " | Dest: " << destinationIP
                << " | Protocol: " << protocol
                << " | Size: " << size
                << " | Time: " << timestamp << endl;
    }
};

// ---------------- Packet Generator ----------------
class PacketGenerator {
public:
    string generateIP() {
        return to_string(rand()%256) + "." +
                to_string(rand()%256) + "." +
                to_string(rand()%256) + "." +
                to_string(rand()%256);
    }

    string generateProtocol() {
        string protocols[] = {"TCP", "UDP", "ICMP", "HTTP"};
        return protocols[rand()%4];
    }

    Packet generatePacket(int seq) {
        time_t now = time(0);
        string timeStr = ctime(&now);

        return Packet(seq, generateIP(), generateIP(),
            generateProtocol(), rand()%1500 + 64, timeStr);
    }
};

// ---------------- Analyzer ----------------
class Analyzer {
public:
    void analyze(vector<Packet>& packets) {
        map<string,int> protocolCount;
        map<string,int> sourceCount;
        int totalSize = 0;

        for(auto &p : packets) {
            protocolCount[p.protocol]++;
            sourceCount[p.sourceIP]++;
            totalSize += p.size;
        }

        cout << "\n---- Traffic Analysis ----\n";
        cout << "Total Packets: " << packets.size() << endl;

        cout << "\nProtocol Distribution:\n";
        for(auto &p : protocolCount)
            cout << p.first << " : " << p.second << endl;

        cout << "\nTop Talkers (High Traffic Sources):\n";
        for(auto &s : sourceCount)
            if(s.second > 5)
                cout << s.first << " -> " << s.second << " packets (Suspicious)\n";

        cout << "\nTotal Data Transferred: " << totalSize << " bytes\n";
        cout << "Average Packet Size: "
            << (packets.empty() ? 0 : totalSize/packets.size())
            << " bytes\n";
    }
};

// ---------------- Traffic Report ----------------
class TrafficReport {
public:
    void exportReport(vector<Packet>& packets) {
        ofstream file("packet_report.txt");

        for(auto &p : packets) {
            file << p.sequenceNumber << ","
                << p.sourceIP << ","
                << p.destinationIP << ","
                << p.protocol << ","
                << p.size << ","
                << p.timestamp;
        }

        file.close();
        cout << "Report exported to packet_report.txt\n";
    }
};

// ---------------- Controller ----------------
class Controller {
private:
    vector<Packet> buffer;
    PacketGenerator generator;
    Analyzer analyzer;
    TrafficReport report;
    int sequence = 1;

public:
    void start() {
        int choice;

        do {
            cout << "\n===== Network Packet Analyzer =====\n";
            cout << "1. Generate Packets\n";
            cout << "2. Display Packets\n";
            cout << "3. Analyze Traffic\n";
            cout << "4. Export Report\n";
            cout << "5. Clear Logs\n";
            cout << "0. Exit\n";
            cout << "Enter choice: ";
            cin >> choice;

            switch(choice) {
                case 1: {
                    int n;
                    cout << "How many packets to generate? ";
                    cin >> n;
                    for(int i=0;i<n;i++)
                        buffer.push_back(generator.generatePacket(sequence++));
                    cout << n << " packets generated.\n";
                    break;
                }
                case 2:
                    for(auto &p : buffer)
                        p.display();
                    break;
                case 3:
                    analyzer.analyze(buffer);
                    break;
                case 4:
                    report.exportReport(buffer);
                    break;
                case 5:
                    buffer.clear();
                    cout << "Logs cleared.\n";
                    break;
            }

        } while(choice != 0);
    }
};

// ---------------- Main ----------------
int main() {
    srand(time(0));
    Controller system;
    system.start();
    return 0;
}