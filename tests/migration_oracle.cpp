// Test-only C++ reference exporter. Never linked into the Rust application.
#include "core/capture_file.h"
#include <iomanip>
#include <iostream>
#include <sstream>
using namespace etherscope;
std::string quoted(std::string_view value) {
    std::ostringstream out; out << '"';
    for (const unsigned char c : value) {
        switch(c) {
        case '"': out << "\\\""; break; case '\\': out << "\\\\"; break;
        case '\n': out << "\\n"; break; case '\r': out << "\\r"; break; case '\t': out << "\\t"; break;
        default: if(c<32) out << "\\u00" << std::hex << std::setw(2) << std::setfill('0') << unsigned(c); else out << char(c);
        }
    }
    return out.str()+'"';
}
void fields(const std::vector<Field>& values) {
    std::cout << '[';
    for(std::size_t n=0;n<values.size();++n) {
        if(n) std::cout << ',';
        const auto &f=values[n];
        std::cout << "{\"key\":" << quoted(f.key) << ",\"name\":" << quoted(f.name)
                  << ",\"value\":" << quoted(f.value) << ",\"offset\":" << f.offset
                  << ",\"length\":" << f.length << ",\"children\":";
        fields(f.children); std::cout << '}';
    }
    std::cout << ']';
}
#ifdef _WIN32
int wmain(int argc,wchar_t** argv) {
#else
int main(int argc,char** argv) {
#endif
    if(argc!=2) return 2;
    try {
        CaptureReader reader{std::filesystem::path(argv[1])};std::uint64_t id=0;
        while(auto raw=reader.next()) {
            auto packet=decodePacket(std::move(*raw));packet.id=++id;
            std::cout << "{\"id\":" << quoted(std::to_string(id)) << ",\"protocol\":" << quoted(packet.protocol)
                      << ",\"source\":" << quoted(packet.source) << ",\"destination\":" << quoted(packet.destination)
                      << ",\"summary\":" << quoted(packet.summary) << ",\"error\":" << quoted(packet.error)
                      << ",\"timestampNs\":" << quoted(std::to_string(packet.raw.timestampNs)) << ",\"length\":" << packet.raw.bytes.size()
                      << ",\"originalLength\":" << packet.raw.originalLength << ",\"linkType\":" << packet.raw.linkType << ",\"interfaceId\":" << packet.raw.interfaceId << ",\"fields\":";
            fields(packet.fields);std::cout << "}\n";
        }
        return 0;
    }catch(const std::exception& error){std::cerr << error.what()<<'\n';return 1;}
}
