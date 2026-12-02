use super::*;
impl Decoder<'_> {
    pub(super) fn tcp(&mut self, o: usize, end: usize, partial: bool, complete: bool) {
        self.s.protocol = "TCP".into();
        if self.has(o, 13, end) && self.b[o + 12] >> 4 < 5 {
            self.fail("TCP 数据偏移异常");
            return;
        }
        if !self.has(o, 20, end) || !self.has(o, (self.b[o + 12] >> 4) as usize * 4, end) {
            if partial {
                self.warn("不完整首部");
                let mut g = field("TCP", "不完整首部", o, end - o);
                if self.has(o, 4, end) {
                    g.children.extend([
                        field("源端口", u16_at(self.b, o), o, 2),
                        field("目的端口", u16_at(self.b, o + 2), o + 2, 2),
                    ]);
                }
                if self.has(o, 8, end) {
                    g.children
                        .push(field("序列号", u32_at(self.b, o + 4), o + 4, 4));
                }
                self.push(g);
                self.s.summary = "TCP 不完整首部".into();
            } else {
                self.fail(if self.has(o, 20, end) {
                    "TCP 选项被截断"
                } else {
                    "TCP 首部被截断"
                });
            }
            return;
        }
        let n = (self.b[o + 12] >> 4) as usize * 4;
        let t = TcpInfo {
            source_port: u16_at(self.b, o),
            destination_port: u16_at(self.b, o + 2),
            sequence: u32_at(self.b, o + 4),
            acknowledgment: u32_at(self.b, o + 8),
            payload_length: end - o - n,
            flags: self.b[o + 13],
            complete_segment: complete,
            payload_offset: o + n,
        };
        let flags = [
            (128, "CWR"),
            (64, "ECE"),
            (32, "URG"),
            (16, "ACK"),
            (8, "PSH"),
            (4, "RST"),
            (2, "SYN"),
            (1, "FIN"),
        ]
        .into_iter()
        .filter_map(|(bit, name)| if t.flags & bit != 0 { Some(name) } else { None })
        .collect::<Vec<_>>()
        .join(" ");
        let mut g = field("TCP", "传输控制协议", o, n);
        g.children = vec![
            field("源端口", t.source_port, o, 2),
            field("目的端口", t.destination_port, o + 2, 2),
            field("序列号", t.sequence, o + 4, 4),
            field("确认号", t.acknowledgment, o + 8, 4),
            field("首部长度", format!("{n} 字节"), o + 12, 1),
            field("保留位", hex((self.b[o + 12] >> 1) & 7, 2), o + 12, 1),
            field("标志", format!("{} {flags}", hex(t.flags, 2)), o + 12, 2),
            field("窗口", u16_at(self.b, o + 14), o + 14, 2),
            field("检验和", hex(u16_at(self.b, o + 16), 4), o + 16, 2),
            field("紧急指针", u16_at(self.b, o + 18), o + 18, 2),
        ];
        if n > 20 {
            g.children
                .push(field("选项", format!("{} 字节", n - 20), o + 20, n - 20));
        }
        self.push(g);
        self.s.summary = format!("{} -> {} [{flags}]", t.source_port, t.destination_port);
        self.meta.tcp = Some(t);
    }
    pub(super) fn udp(&mut self, o: usize, end: usize, fragmented: bool) {
        self.s.protocol = "UDP".into();
        if !self.has(o, 8, end) {
            self.fail("UDP 首部被截断");
            return;
        }
        let n = u16_at(self.b, o + 4) as usize;
        let mut g = field("UDP", "用户数据报协议", o, 8);
        g.children = vec![
            field("源端口", u16_at(self.b, o), o, 2),
            field("目的端口", u16_at(self.b, o + 2), o + 2, 2),
            field("长度", n, o + 4, 2),
            field("检验和", hex(u16_at(self.b, o + 6), 4), o + 6, 2),
        ];
        if n < 8 || (!fragmented && n > end - o) {
            self.fail("UDP 长度异常或数据被截断");
        }
        if n >= 8 {
            self.meta.udp = Some(UdpInfo {
                source_port: u16_at(self.b, o),
                destination_port: u16_at(self.b, o + 2),
                payload_offset: o + 8,
                payload_length: n.min(end - o) - 8,
                complete: !fragmented && n <= end - o,
            });
        }
        self.push(g);
        self.s.summary = format!(
            "{} -> {}  {n} 字节",
            u16_at(self.b, o),
            u16_at(self.b, o + 2)
        );
    }
    pub(super) fn icmp(&mut self, o: usize, end: usize, fragmented: bool, complete: bool) {
        self.s.protocol = "ICMP".into();
        if self.has(o, 1, end) {
            self.meta.icmp_type = Some(self.b[o]);
        }
        if !self.has(o, 8, end) {
            self.fail("ICMP 首部被截断");
            return;
        }
        let t = self.b[o];
        let code = self.b[o + 1];
        let label = match t {
            8 => "回显请求",
            0 => "回显应答",
            11 => "时间超过",
            3 => "目的地址不可达",
            _ => "其他 ICMP",
        };
        let mut g = field("ICMP", label, o, end - o);
        g.children = vec![
            field("类型", format!("{t}  {label}"), o, 1),
            field("代码", code, o + 1, 1),
            self.checksum_field(
                "检验和",
                o + 2,
                if complete && !fragmented {
                    Some(self.checksum(o, end, o + 2))
                } else {
                    None
                },
            ),
        ];
        if t == 0 || t == 8 {
            g.children.extend([
                field("标识符", u16_at(self.b, o + 4), o + 4, 2),
                field("序列号", u16_at(self.b, o + 6), o + 6, 2),
            ]);
        } else if t == 3 || t == 11 {
            g.children.push(field(
                "保留/类型相关字段",
                hex(u32_at(self.b, o + 4), 8),
                o + 4,
                4,
            ));
            if t == 3 && code == 4 {
                g.children
                    .push(field("下一跳 MTU", u16_at(self.b, o + 6), o + 6, 2));
            }
            let reason = if t == 11 {
                match code {
                    0 => "传输中 TTL 耗尽",
                    1 => "分片重组超时",
                    _ => "未知代码",
                }
            } else {
                [
                    "网络不可达",
                    "主机不可达",
                    "协议不可达",
                    "端口不可达",
                    "需要分片但 DF 已设置",
                    "源路由失败",
                ]
                .get(code as usize)
                .copied()
                .unwrap_or("其他不可达原因")
            };
            g.children.push(field("原因", reason, o + 1, 1));
            let q = o + 8;
            if self.has(q, 20, end) && self.b[q] >> 4 == 4 {
                let n = (self.b[q] & 15) as usize * 4;
                if n < 20 || !self.has(q, n, end) {
                    self.fail("ICMP 引用的 IPv4 首部长度异常或被截断");
                } else {
                    let mut quote = field("引用的原始 IPv4 首部", "错误报文内的原始数据", q, n);
                    quote.children = vec![
                        field("源地址", ip4(&self.b[q + 12..q + 16]), q + 12, 4),
                        field("目的地址", ip4(&self.b[q + 16..q + 20]), q + 16, 4),
                        field("协议", self.b[q + 9], q + 9, 1),
                    ];
                    g.children.push(quote);
                    if !self.has(q + n, 8, end) && !fragmented {
                        self.fail("ICMP 错误报文引用的数据不足 8 字节");
                    }
                }
            } else if !fragmented {
                self.fail("ICMP 错误报文缺少原始 IPv4 首部");
            }
        } else {
            g.children.push(field(
                "类型相关字段",
                hex(u32_at(self.b, o + 4), 8),
                o + 4,
                4,
            ));
        }
        if end > o + 8 {
            g.children.push(field(
                "数据",
                format!("{} 字节", end - o - 8),
                o + 8,
                end - o - 8,
            ));
        }
        self.push(g);
        self.s.summary = format!("{label}  Code {code}");
    }
    pub(super) fn icmpv6(&mut self, o: usize, end: usize, hop: u8) {
        self.s.protocol = "ICMPv6".into();
        if !self.has(o, 4, end) {
            self.fail("ICMPv6 公共首部被截断");
            return;
        }
        let t = self.b[o];
        let code = self.b[o + 1];
        self.meta.icmp_type = Some(t);
        let label = match t {
            1 => "目的地址不可达",
            2 => "数据包过大",
            3 => "时间超过",
            4 => "参数问题",
            128 => "回显请求",
            129 => "回显应答",
            133 => "路由器请求",
            134 => "路由器通告",
            135 => "邻居请求",
            136 => "邻居通告",
            137 => "重定向",
            _ => "其他 ICMPv6",
        };
        let mut g = field("ICMPv6", label, o, end - o);
        g.children = vec![
            field("类型", format!("{t}  {label}"), o, 1),
            field("代码", code, o + 1, 1),
            field("检验和", hex(u16_at(self.b, o + 2), 4), o + 2, 2),
        ];
        let n = match t {
            0..=129 | 133 => 8,
            134 => 16,
            135 | 136 => 24,
            137 => 40,
            _ => 4,
        };
        if !self.has(o, n, end) {
            self.fail("ICMPv6 类型相关首部被截断");
            self.push(g);
            return;
        }
        match t {
            128 | 129 => g.children.extend([
                field("标识符", u16_at(self.b, o + 4), o + 4, 2),
                field("序列号", u16_at(self.b, o + 6), o + 6, 2),
            ]),
            0..=127 => {
                g.children.push(field(
                    if t == 2 {
                        "MTU"
                    } else if t == 4 {
                        "指针"
                    } else {
                        "保留字段"
                    },
                    u32_at(self.b, o + 4),
                    o + 4,
                    4,
                ));
                if self.has(o + 8, 40, end) && self.b[o + 8] >> 4 == 6 {
                    let mut quote = field(
                        "引用的原始 IPv6 首部",
                        "错误报文引用; 不递归解析",
                        o + 8,
                        40,
                    );
                    quote.children = vec![
                        field("源地址", ip6(&self.b[o + 16..o + 32]), o + 16, 16),
                        field("目的地址", ip6(&self.b[o + 32..o + 48]), o + 32, 16),
                    ];
                    g.children.push(quote);
                }
            }
            134 => g.children.extend([
                field("当前跳数限制", self.b[o + 4], o + 4, 1),
                field("标志", hex(self.b[o + 5], 2), o + 5, 1),
                field("路由器寿命", u16_at(self.b, o + 6), o + 6, 2),
                field("可达时间", u32_at(self.b, o + 8), o + 8, 4),
                field("重传计时器", u32_at(self.b, o + 12), o + 12, 4),
            ]),
            135..=137 => {
                if t == 136 {
                    g.children.push(field(
                        "标志",
                        format!(
                            "R={} S={} O={}",
                            (self.b[o + 4] >> 7) & 1,
                            (self.b[o + 4] >> 6) & 1,
                            (self.b[o + 4] >> 5) & 1
                        ),
                        o + 4,
                        4,
                    ));
                }
                g.children
                    .push(field("目标地址", ip6(&self.b[o + 8..o + 24]), o + 8, 16));
                if t == 137 {
                    g.children.push(field(
                        "重定向目的地址",
                        ip6(&self.b[o + 24..o + 40]),
                        o + 24,
                        16,
                    ));
                }
            }
            _ => {}
        }
        if (133..=137).contains(&t) {
            if hop != 255 || code != 0 {
                self.warn("邻居发现报文的跳数限制应为 255、代码应为 0")
            }
            self.nd_options(&mut g, o + n, end);
        } else if end > o + n {
            g.children.push(field(
                "数据",
                format!("{} 字节", end - o - n),
                o + n,
                end - o - n,
            ));
        }
        self.push(g);
        self.s.summary = format!("ICMPv6 {label}  Code {code}");
    }
    fn nd_options(&mut self, g: &mut Field, mut o: usize, end: usize) {
        while o < end {
            if g.children.len() >= 400 {
                self.warn("Neighbor discovery field limit reached");
                return;
            }
            if !self.has(o, 2, end) {
                self.fail("ICMPv6 邻居发现选项被截断");
                return;
            }
            let t = self.b[o];
            let n = self.b[o + 1] as usize * 8;
            if n == 0 || !self.has(o, n, end) {
                self.fail("ICMPv6 邻居发现选项长度异常或被截断");
                return;
            }
            let mut f = field("邻居发现选项", format!("类型 {t}"), o, n);
            f.children = vec![
                field("类型", t, o, 1),
                field("长度", format!("{n} 字节"), o + 1, 1),
            ];
            match t {
                1 | 2 => {
                    if n != 8 {
                        self.fail("Ethernet 邻居发现链路地址选项长度异常")
                    } else {
                        f.children.push(field(
                            if t == 1 {
                                "源链路地址"
                            } else {
                                "目标链路地址"
                            },
                            format_mac(&self.b[o + 2..o + 8]),
                            o + 2,
                            6,
                        ));
                    }
                }
                3 => {
                    if n != 32 {
                        self.fail("IPv6 前缀信息选项长度异常")
                    } else {
                        f.children.extend([
                            field("前缀长度", self.b[o + 2], o + 2, 1),
                            field("标志", hex(self.b[o + 3], 2), o + 3, 1),
                            field("有效寿命", u32_at(self.b, o + 4), o + 4, 4),
                            field("首选寿命", u32_at(self.b, o + 8), o + 8, 4),
                            field("前缀", ip6(&self.b[o + 16..o + 32]), o + 16, 16),
                        ]);
                        if self.b[o + 2] > 128 {
                            self.fail("IPv6 前缀长度超过 128")
                        }
                    }
                }
                5 => {
                    if n != 8 {
                        self.fail("IPv6 MTU 选项长度异常")
                    } else {
                        f.children
                            .push(field("MTU", u32_at(self.b, o + 4), o + 4, 4));
                    }
                }
                _ => {
                    if n > 2 {
                        f.children
                            .push(field("选项数据", format!("{} 字节", n - 2), o + 2, n - 2));
                    }
                }
            }
            g.children.push(f);
            o += n;
        }
    }
}
