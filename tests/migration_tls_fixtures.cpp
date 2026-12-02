// Test-only fixture producer. No C++ code is linked into the Rust application.
#define main original_tls_tests_main
#include "tls_tests.cpp"
#undef main
#include <fstream>
int main(int argc,char **argv){
 if(argc!=2)return 2;
 std::ofstream out(argv[1]);
 for(auto suite:{0x1301,0x1302,0x1303}){
  auto c=sample(static_cast<std::uint16_t>(suite),true,true);
  out<<suite<<'\n'<<hex(c.bytes[0])<<'\n'<<hex(c.bytes[1])<<'\n';
  for(unsigned side=0;side<2;++side){out<<c.input[side].sources.size()<<'\n';for(const auto&s:c.input[side].sources)out<<s.packetId<<' '<<s.rawOffset<<' '<<s.length<<' '<<s.bufferOffset<<'\n';}
  out<<c.keylog<<"END\n";
 }
 return out?0:1;
}
