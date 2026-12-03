// ============================================================================
//  CAN Bus Vehicle Diagnostic Log Analyzer
//  Concepts: classes & constructors, inheritance, runtime polymorphism,
//            STL map/vector, string parsing, file I/O, exception handling,
//            search and frequency analysis.
//
//  Log format (SocketCAN "candump -L" style), one frame per line:
//      (timestamp) interface ID#DATA
//      (0.010000) can0 100#0FA0800000000000
//
//  Build:  g++ -std=c++17 -Wall -Wextra -o can_analyzer can_analyzer.cpp
//  Run  :  ./can_analyzer sample_can.log
// ============================================================================

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// ----------------------------------------------------------------------------
// Custom exceptions
// ----------------------------------------------------------------------------
class FrameParseError : public std::runtime_error {
public:
    explicit FrameParseError(const std::string& msg) : std::runtime_error(msg) {}
};

class FileError : public std::runtime_error {
public:
    explicit FileError(const std::string& msg) : std::runtime_error(msg) {}
};

// ----------------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------------
static std::string toHex(uint32_t value, int width = 0) {
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setfill('0') << std::setw(width) << value;
    return oss.str();
}

static bool isHexString(const std::string& s) {
    return !s.empty() &&
           std::all_of(s.begin(), s.end(),
                       [](unsigned char c) { return std::isxdigit(c) != 0; });
}

static std::string toUpper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::toupper(c); });
    return s;
}

// ----------------------------------------------------------------------------
// CANFrame : one message on the bus
// ----------------------------------------------------------------------------
class CANFrame {
    double timestamp_;
    uint32_t id_;
    std::vector<uint8_t> data_;

public:
    CANFrame(double timestamp, uint32_t id, std::vector<uint8_t> data)
        : timestamp_(timestamp), id_(id), data_(std::move(data)) {
        if (data_.size() > 8)
            throw FrameParseError("data length " + std::to_string(data_.size()) +
                                  " exceeds 8 bytes (classic CAN)");
        if (id_ > 0x1FFFFFFF)
            throw FrameParseError("identifier exceeds 29 bits");
    }

    double timestamp() const { return timestamp_; }
    uint32_t id() const { return id_; }
    const std::vector<uint8_t>& data() const { return data_; }
    size_t dlc() const { return data_.size(); }

    std::string dataHex() const {
        std::string out;
        for (size_t i = 0; i < data_.size(); ++i) {
            if (i) out += ' ';
            out += toHex(data_[i], 2);
        }
        return out.empty() ? "(no data)" : out;
    }
};

// ----------------------------------------------------------------------------
// LogParser : converts a text line into a CANFrame (string parsing)
// ----------------------------------------------------------------------------
class LogParser {
public:
    CANFrame parse(const std::string& line) const {
        // 1) timestamp between ( )
        size_t open = line.find('(');
        size_t close = line.find(')');
        if (open == std::string::npos || close == std::string::npos || close < open)
            throw FrameParseError("missing (timestamp)");

        double ts = 0.0;
        try {
            ts = std::stod(line.substr(open + 1, close - open - 1));
        } catch (const std::exception&) {
            throw FrameParseError("invalid timestamp");
        }

        // 2) interface name and ID#DATA
        std::istringstream iss(line.substr(close + 1));
        std::string iface, frame;
        if (!(iss >> iface >> frame))
            throw FrameParseError("expected '<interface> ID#DATA'");

        size_t hash = frame.find('#');
        if (hash == std::string::npos)
            throw FrameParseError("missing '#' between ID and DATA");

        std::string idStr = frame.substr(0, hash);
        std::string dataStr = frame.substr(hash + 1);

        if (!isHexString(idStr) || idStr.size() > 8)
            throw FrameParseError("invalid identifier '" + idStr + "'");
        if (!dataStr.empty() && !isHexString(dataStr))
            throw FrameParseError("non-hex characters in data");
        if (dataStr.size() % 2 != 0)
            throw FrameParseError("odd number of hex digits in data");

        uint32_t id = static_cast<uint32_t>(std::stoul(idStr, nullptr, 16));

        // 3) data bytes, two hex chars each
        std::vector<uint8_t> bytes;
        for (size_t i = 0; i < dataStr.size(); i += 2)
            bytes.push_back(static_cast<uint8_t>(std::stoul(dataStr.substr(i, 2), nullptr, 16)));

        return CANFrame(ts, id, std::move(bytes));
    }
};

// ----------------------------------------------------------------------------
// MessageDecoder : abstract base class -> runtime polymorphism
// ----------------------------------------------------------------------------
class MessageDecoder {
protected:
    uint32_t id_;
    std::string name_;

    void requireBytes(const CANFrame& f, size_t n) const {
        if (f.dlc() < n)
            throw std::length_error(name_ + ": expected at least " + std::to_string(n) +
                                    " data bytes, got " + std::to_string(f.dlc()));
    }

public:
    MessageDecoder(uint32_t id, std::string name) : id_(id), name_(std::move(name)) {}
    virtual ~MessageDecoder() = default;

    uint32_t id() const { return id_; }
    const std::string& name() const { return name_; }

    // pure virtual : every concrete decoder must provide these
    virtual std::string decode(const CANFrame& f) const = 0;
    // optional : by default nothing is abnormal
    virtual bool isAbnormal(const CANFrame&) const { return false; }
};

// 0x100 : Engine data  -> RPM (bytes 0-1, 0.25 rpm/bit), throttle (byte 2, 0-255 -> 0-100 %)
class EngineDecoder : public MessageDecoder {
    double rpm(const CANFrame& f) const {
        return ((f.data()[0] << 8) | f.data()[1]) / 4.0;
    }

public:
    EngineDecoder() : MessageDecoder(0x100, "Engine") {}

    std::string decode(const CANFrame& f) const override {
        requireBytes(f, 3);
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(1) << "RPM=" << rpm(f)
            << "  Throttle=" << (f.data()[2] * 100.0 / 255.0) << "%";
        return oss.str();
    }
    bool isAbnormal(const CANFrame& f) const override {
        requireBytes(f, 3);
        return rpm(f) > 6500.0;  // over-rev
    }
};

// 0x200 : Vehicle speed -> bytes 0-1, 0.01 km/h per bit
class SpeedDecoder : public MessageDecoder {
    double speed(const CANFrame& f) const {
        return ((f.data()[0] << 8) | f.data()[1]) * 0.01;
    }

public:
    SpeedDecoder() : MessageDecoder(0x200, "Speed") {}

    std::string decode(const CANFrame& f) const override {
        requireBytes(f, 2);
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(2) << "Speed=" << speed(f) << " km/h";
        return oss.str();
    }
    bool isAbnormal(const CANFrame& f) const override {
        requireBytes(f, 2);
        return speed(f) > 180.0;  // over-speed
    }
};

// 0x300 : Temperature -> byte 0 = coolant (offset -40 C), byte 1 = oil (offset -40 C)
class TemperatureDecoder : public MessageDecoder {
public:
    TemperatureDecoder() : MessageDecoder(0x300, "Temperature") {}

    std::string decode(const CANFrame& f) const override {
        requireBytes(f, 2);
        std::ostringstream oss;
        oss << "Coolant=" << (f.data()[0] - 40) << " C  Oil=" << (f.data()[1] - 40) << " C";
        return oss.str();
    }
    bool isAbnormal(const CANFrame& f) const override {
        requireBytes(f, 2);
        return (f.data()[0] - 40) > 110 || (f.data()[1] - 40) > 150;  // overheating
    }
};

// 0x7E8 : Diagnostic Trouble Codes -> byte 0 = count, then 2 bytes per code
class DTCDecoder : public MessageDecoder {
    static std::string formatDTC(uint8_t hi, uint8_t lo) {
        static const char letters[] = {'P', 'C', 'B', 'U'};
        std::ostringstream oss;
        oss << letters[(hi >> 6) & 0x3] << ((hi >> 4) & 0x3) << toHex(hi & 0x0F, 1)
            << toHex(lo, 2);
        return oss.str();
    }

public:
    DTCDecoder() : MessageDecoder(0x7E8, "DTC") {}

    std::string decode(const CANFrame& f) const override {
        requireBytes(f, 1);
        size_t count = f.data()[0];
        if (count == 0) return "No active fault codes";
        if (f.dlc() < 1 + 2 * count)
            throw std::length_error(name_ + ": frame too short for " +
                                    std::to_string(count) + " code(s)");
        std::string out = std::to_string(count) + " fault code(s):";
        for (size_t i = 0; i < count; ++i)
            out += " " + formatDTC(f.data()[1 + 2 * i], f.data()[2 + 2 * i]);
        return out;
    }
    bool isAbnormal(const CANFrame& f) const override {
        requireBytes(f, 1);
        return f.data()[0] > 0;  // any fault code is abnormal
    }
};

// ----------------------------------------------------------------------------
// LogAnalyzer : loads the log, then does decode / search / frequency analysis
// ----------------------------------------------------------------------------
class LogAnalyzer {
    LogParser parser_;
    std::vector<CANFrame> frames_;
    std::map<uint32_t, size_t> frequency_;                          // ID -> count
    std::map<uint32_t, std::unique_ptr<MessageDecoder>> decoders_;  // ID -> decoder
    size_t badLines_ = 0;

    const MessageDecoder* decoderFor(uint32_t id) const {
        auto it = decoders_.find(id);
        return it == decoders_.end() ? nullptr : it->second.get();
    }

    void printFrameLine(const CANFrame& f) const {
        std::cout << "[" << std::fixed << std::setprecision(6) << f.timestamp() << "] 0x"
                  << toHex(f.id(), 3) << "  " << f.dataHex();
        if (const MessageDecoder* d = decoderFor(f.id())) {
            try {
                std::string text = d->decode(f);  // polymorphic call (may throw)
                std::cout << "  ->  " << d->name() << ": " << text;
            } catch (const std::exception& e) {
                std::cout << "  ->  (decode error: " << e.what() << ")";
            }
        }
        std::cout << "\n";
    }

public:
    LogAnalyzer() {
        auto add = [this](std::unique_ptr<MessageDecoder> d) {
            uint32_t id = d->id();
            decoders_[id] = std::move(d);
        };
        add(std::make_unique<EngineDecoder>());
        add(std::make_unique<SpeedDecoder>());
        add(std::make_unique<TemperatureDecoder>());
        add(std::make_unique<DTCDecoder>());
    }

    // ---- file I/O + parsing ------------------------------------------------
    void loadFile(const std::string& path) {
        std::ifstream in(path);
        if (!in.is_open()) throw FileError("cannot open file '" + path + "'");

        frames_.clear();
        frequency_.clear();
        badLines_ = 0;

        std::string line;
        size_t lineNo = 0;
        while (std::getline(in, line)) {
            ++lineNo;
            // skip blank lines and comments
            if (line.find_first_not_of(" \t\r\n") == std::string::npos || line[0] == '#')
                continue;
            try {
                CANFrame f = parser_.parse(line);
                ++frequency_[f.id()];
                frames_.push_back(std::move(f));
            } catch (const FrameParseError& e) {
                ++badLines_;
                std::cerr << "  [warn] line " << lineNo << " skipped: " << e.what() << "\n";
            }
        }
        if (in.bad()) throw FileError("I/O error while reading '" + path + "'");
    }

    bool empty() const { return frames_.empty(); }

    // ---- summary -----------------------------------------------------------
    void printSummary() const {
        std::cout << "\n=== Log summary ===\n";
        std::cout << "Valid frames   : " << frames_.size() << "\n";
        std::cout << "Skipped lines  : " << badLines_ << "\n";
        std::cout << "Unique CAN IDs : " << frequency_.size() << "\n";
        if (!frames_.empty()) {
            double t0 = frames_.front().timestamp(), t1 = frames_.back().timestamp();
            std::cout << std::fixed << std::setprecision(3);
            std::cout << "Duration       : " << (t1 - t0) << " s\n";
            if (t1 > t0)
                std::cout << "Average load   : " << (frames_.size() / (t1 - t0)) << " frames/s\n";
        }
    }

    // ---- frequency analysis ------------------------------------------------
    void printFrequency() const {
        std::vector<std::pair<uint32_t, size_t>> v(frequency_.begin(), frequency_.end());
        std::sort(v.begin(), v.end(),
                  [](const auto& a, const auto& b) { return a.second > b.second; });

        std::cout << "\n=== Frequency analysis (most frequent first) ===\n";
        std::cout << std::left << std::setw(10) << "ID" << std::setw(14) << "Name"
                  << std::setw(8) << "Count" << "Share\n";
        for (const auto& [id, count] : v) {
            const MessageDecoder* d = decoderFor(id);
            std::cout << std::left << std::setw(10) << ("0x" + toHex(id, 3)) << std::setw(14)
                      << (d ? d->name() : "Unknown") << std::setw(8) << count << std::fixed
                      << std::setprecision(1) << (100.0 * count / frames_.size()) << "% "
                      << std::string(static_cast<size_t>(20.0 * count / frames_.size()), '#')
                      << "\n";
        }
    }

    // ---- search ------------------------------------------------------------
    std::vector<const CANFrame*> searchById(uint32_t id) const {
        std::vector<const CANFrame*> out;
        for (const auto& f : frames_)
            if (f.id() == id) out.push_back(&f);
        return out;
    }

    // finds frames whose data bytes contain the given hex pattern, e.g. "FF00"
    std::vector<const CANFrame*> searchByData(const std::string& hexPattern) const {
        std::string pat = toUpper(hexPattern);
        std::vector<const CANFrame*> out;
        for (const auto& f : frames_) {
            std::string compact;
            for (uint8_t b : f.data()) compact += toHex(b, 2);
            if (compact.find(pat) != std::string::npos) out.push_back(&f);
        }
        return out;
    }

    void printFrames(const std::vector<const CANFrame*>& list) const {
        if (list.empty()) {
            std::cout << "No matching frames found.\n";
            return;
        }
        std::cout << list.size() << " matching frame(s):\n";
        for (const CANFrame* f : list) printFrameLine(*f);
    }

    // ---- decode all --------------------------------------------------------
    void printAllDecoded(size_t limit = 0) const {
        std::cout << "\n=== Decoded frames ===\n";
        size_t n = 0;
        for (const auto& f : frames_) {
            printFrameLine(f);
            if (limit && ++n >= limit) {
                std::cout << "... (showing first " << limit << ")\n";
                break;
            }
        }
    }

    // ---- diagnostics / alerts ---------------------------------------------
    void printAlerts() const {
        std::cout << "\n=== Diagnostic alerts ===\n";
        size_t alerts = 0;
        for (const auto& f : frames_) {
            const MessageDecoder* d = decoderFor(f.id());
            if (!d) continue;
            try {
                if (d->isAbnormal(f)) {  // polymorphic call
                    std::string text = d->decode(f);
                    ++alerts;
                    std::cout << "[ALERT] t=" << std::fixed << std::setprecision(3)
                              << f.timestamp() << "s  " << d->name() << ": " << text << "\n";
                }
            } catch (const std::exception& e) {
                std::cout << "[WARN ] t=" << f.timestamp() << "s  " << d->name()
                          << " frame malformed: " << e.what() << "\n";
            }
        }
        if (alerts == 0) std::cout << "No abnormal values detected.\n";
        else std::cout << "Total alerts: " << alerts << "\n";
    }

    // ---- unknown IDs -------------------------------------------------------
    void printUnknownIds() const {
        std::cout << "\n=== IDs without a decoder ===\n";
        bool any = false;
        for (const auto& [id, count] : frequency_)
            if (!decoderFor(id)) {
                std::cout << "0x" << toHex(id, 3) << "  (" << count << " frames)\n";
                any = true;
            }
        if (!any) std::cout << "None. All IDs are known.\n";
    }
};

// ----------------------------------------------------------------------------
// Menu-driven main
// ----------------------------------------------------------------------------
static void printMenu() {
    std::cout << "\n------ CAN Bus Diagnostic Log Analyzer ------\n"
                 " 1. Summary\n"
                 " 2. Frequency analysis by CAN ID\n"
                 " 3. Search by CAN ID\n"
                 " 4. Search by data pattern (hex)\n"
                 " 5. Decode all frames\n"
                 " 6. Show diagnostic alerts\n"
                 " 7. List unknown IDs\n"
                 " 8. Load another log file\n"
                 " 0. Exit\n"
                 "Choice: ";
}

int main(int argc, char* argv[]) {
    LogAnalyzer analyzer;
    std::string path;

    if (argc > 1) {
        path = argv[1];
    } else {
        std::cout << "Enter log file path: ";
        std::getline(std::cin, path);
    }

    try {
        analyzer.loadFile(path);
        std::cout << "Loaded '" << path << "'.\n";
    } catch (const FileError& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }

    std::string choice;
    while (true) {
        printMenu();
        if (!std::getline(std::cin, choice) || choice == "0") break;

        try {
            if (choice == "1") {
                analyzer.printSummary();
            } else if (choice == "2") {
                analyzer.printFrequency();
            } else if (choice == "3") {
                std::cout << "CAN ID (hex, e.g. 100): ";
                std::string s;
                std::getline(std::cin, s);
                if (!isHexString(s) || s.size() > 8)
                    throw std::invalid_argument("'" + s + "' is not a valid hex ID");
                analyzer.printFrames(analyzer.searchById(
                    static_cast<uint32_t>(std::stoul(s, nullptr, 16))));
            } else if (choice == "4") {
                std::cout << "Hex pattern (e.g. FF00): ";
                std::string s;
                std::getline(std::cin, s);
                if (!isHexString(s))
                    throw std::invalid_argument("pattern must be hexadecimal");
                analyzer.printFrames(analyzer.searchByData(s));
            } else if (choice == "5") {
                analyzer.printAllDecoded();
            } else if (choice == "6") {
                analyzer.printAlerts();
            } else if (choice == "7") {
                analyzer.printUnknownIds();
            } else if (choice == "8") {
                std::cout << "New log file path: ";
                std::getline(std::cin, path);
                analyzer.loadFile(path);
                std::cout << "Loaded '" << path << "'.\n";
            } else {
                std::cout << "Invalid choice.\n";
            }
        } catch (const std::exception& e) {
            std::cerr << "Error: " << e.what() << "\n";
        }
    }

    std::cout << "Goodbye.\n";
    return 0;
}
