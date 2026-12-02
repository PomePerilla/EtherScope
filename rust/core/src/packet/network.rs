use super::*;
impl Decoder<'_> {
    pub(super) fn ipv4(&mut self, o: usize) {
        self.s.protocol = "IPv4".into();
        if !self.has(o, 20, self.b.len()) {
            self.fail("IPv4 固定首部被截断");
            return;
        }
        let version = self.b[o] >> 4;
        let n = (self.b[o] & 15) as usize * 4;
        let total = u16_at(self.b, o + 2) as usize;
        if version != 4 || n < 20 || !self.has(o, n, self.b.len()) || total < n {
            self.fail("IPv4 版本、首部长度或总长度异常");
            return;
        }
        let end = self.b.len().min(o + total);
        if total > self.b.len() - o {
            self.fail("IPv4 数据报被截断");
        }
        self.s.source = ip4(&self.b[o + 12..o + 16]);
        self.s.destination = ip4(&self.b[o + 16..o + 20]);
        self.meta.source_ip = self.s.source.parse().ok();
        self.meta.destination_ip = self.s.destination.parse().ok();
        let frag = u16_at(self.b, o + 6);
        let offset = frag & 8191;
        let more = frag & 8192 != 0;
        let mut g = field("IPv4", "网际协议版本 4", o, n);
        g.children = vec![
            field("版本", version, o, 1),
            field("首部长度", format!("{n} 字节"), o, 1),
            field("区分服务 DSCP", self.b[o + 1] >> 2, o + 1, 1),
            field("ECN", self.b[o + 1] & 3, o + 1, 1),
            field("总长度", total, o + 2, 2),
            field("标识", hex(u16_at(self.b, o + 4), 4), o + 4, 2),
            field(
                "标志",
                format!(
                    "保留={} DF={} MF={}",
                    (frag >> 15) & 1,
                    (frag >> 14) & 1,
                    u8::from(more)
                ),
                o + 6,
                2,
            ),
            field("片偏移", format!("{offset} * 8 字节"), o + 6, 2),
            field("生存时间 TTL", self.b[o + 8], o + 8, 1),
            field("上层协议", self.b[o + 9], o + 9, 1),
            self.checksum_field("首部检验和", o + 10, Some(self.checksum(o, o + n, o + 10))),
            field("源地址", &self.s.source, o + 12, 4),
            field("目的地址", &self.s.destination, o + 16, 4),
        ];
        if n > 20 {
            g.children.push(self.ipv4_options(o + 20, o + n));
        }
        self.push(g);
        if offset != 0 || more {
            self.warn("IPv4 分片; 不进行重组")
        }
        if offset != 0 {
            self.s.summary = format!("IPv4 非首片  偏移 {}", offset as usize * 8);
            return;
        }
        let complete = total <= self.b.len() - o;
        match self.b[o + 9] {
            1 => self.icmp(o + n, end, more, complete),
            6 => self.tcp(o + n, end, more && complete, complete && !more),
            17 => self.udp(o + n, end, more),
            v => self.s.summary = format!("IPv4  上层协议 {v}"),
        }
    }
    fn ipv4_options(&mut self, mut o: usize, end: usize) -> Field {
        let mut group = field("选项与填充", format!("{} 字节", end - o), o, end - o);
        while o < end {
            let t = self.b[o];
            let single = t <= 1;
            if !single
                && (!self.has(o, 2, end)
                    || self.b[o + 1] < 2
                    || !self.has(o, self.b[o + 1] as usize, end))
            {
                self.fail("IPv4 选项长度异常");
                group
                    .children
                    .push(field("异常选项", hex(t, 2), o, end - o));
                break;
            }
            let n = if single { 1 } else { self.b[o + 1] as usize };
            let mut opt = field(
                match t {
                    0 => "EOL",
                    1 => "NOP",
                    7 => "记录路由",
                    68 => "时间戳",
                    _ => "未知选项",
                },
                hex(t, 2),
                o,
                n,
            );
            opt.children.push(field("类型", t, o, 1));
            if !single {
                opt.children.push(field("长度", n, o + 1, 1));
            }
            match t {
                7 => {
                    if n < 3 || (n - 3) % 4 != 0 {
                        self.fail("IPv4 记录路由长度异常")
                    } else {
                        let pointer = self.b[o + 2] as usize;
                        opt.children.push(field("指针", pointer, o + 2, 1));
                        if pointer < 4 || pointer > n + 1 || (pointer - 4) % 4 != 0 {
                            self.fail("IPv4 记录路由指针异常")
                        }
                        for at in (o + 3..o + n).step_by(4) {
                            opt.children.push(field(
                                &format!("地址 {}", (at - o - 3) / 4 + 1),
                                ip4(&self.b[at..at + 4]),
                                at,
                                4,
                            ));
                        }
                    }
                }
                68 => {
                    if n < 4 {
                        self.fail("IPv4 时间戳长度异常")
                    } else {
                        let pointer = self.b[o + 2] as usize;
                        let flag = self.b[o + 3] & 15;
                        let stride = if flag == 0 { 4 } else { 8 };
                        opt.children.extend([
                            field("指针", pointer, o + 2, 1),
                            field("溢出", self.b[o + 3] >> 4, o + 3, 1),
                            field("格式", flag, o + 3, 1),
                        ]);
                        if ![0, 1, 3].contains(&flag) {
                            self.fail("IPv4 时间戳格式异常")
                        } else if (n - 4) % stride != 0 {
                            self.fail("IPv4 时间戳长度异常")
                        } else {
                            if pointer < 5 || pointer > n + 1 || (pointer - 5) % stride != 0 {
                                self.fail("IPv4 时间戳指针异常")
                            }
                            for (at, index) in (o + 4..o + n).step_by(stride).zip(1..) {
                                if flag != 0 {
                                    opt.children.push(field(
                                        &format!("地址 {index}"),
                                        ip4(&self.b[at..at + 4]),
                                        at,
                                        4,
                                    ));
                                }
                                let pos = at + if flag != 0 { 4 } else { 0 };
                                opt.children.push(field(
                                    &format!("时间戳 {index}"),
                                    u32_at(self.b, pos),
                                    pos,
                                    4,
                                ));
                            }
                        }
                    }
                }
                _ => {
                    if !single && n > 2 {
                        opt.children
                            .push(field("数据", format!("{} 字节", n - 2), o + 2, n - 2));
                    }
                }
            }
            group.children.push(opt);
            o += n;
            if t == 0 {
                if o < end {
                    group
                        .children
                        .push(field("填充", format!("{} 字节", end - o), o, end - o));
                }
                break;
            }
        }
        group
    }
    pub(super) fn ipv6(&mut self, o: usize) {
        self.s.protocol = "IPv6".into();
        if !self.has(o, 40, self.b.len()) {
            self.fail("IPv6 固定首部被截断");
            return;
        }
        if self.b[o] >> 4 != 6 {
            self.fail("IPv6 版本字段异常");
            return;
        }
        let payload = u16_at(self.b, o + 4) as usize;
        let traffic = (u32_at(self.b, o) >> 20) & 255;
        let mut next = self.b[o + 6];
        let hop = self.b[o + 7];
        self.s.source = ip6(&self.b[o + 8..o + 24]);
        self.s.destination = ip6(&self.b[o + 24..o + 40]);
        self.meta.source_ip = self.s.source.parse().ok();
        self.meta.destination_ip = self.s.destination.parse().ok();
        let mut g = field("IPv6", "网际协议版本 6", o, 40);
        g.children = vec![
            field("版本", 6, o, 1),
            field("流量类别", traffic, o, 2),
            field("区分服务 DSCP", traffic >> 2, o, 2),
            field("ECN", traffic & 3, o, 2),
            field("流标签", hex(u32_at(self.b, o) & 0xfffff, 5), o + 1, 3),
            field("有效载荷长度", payload, o + 4, 2),
            field("下一首部", next, o + 6, 1),
            field("跳数限制", hop, o + 7, 1),
            field("源地址", &self.s.source, o + 8, 16),
            field("目的地址", &self.s.destination, o + 24, 16),
        ];
        self.push(g);
        self.s.summary = format!("IPv6  下一首部 {next}");
        if payload == 0 && next != 59 {
            self.warn("有效载荷长度为 0; 不解析空载荷或 Jumbo Payload");
            return;
        }
        let end = self.b.len().min(o + 40 + payload);
        if payload > self.b.len() - o - 40 {
            self.fail("IPv6 数据报被截断")
        }
        let mut cursor = o + 40;
        let mut fragmented = false;
        let mut seen_fragment = false;
        let mut count = 0;
        while [0, 43, 44, 60, 51].contains(&next) {
            count += 1;
            if count > 16 {
                self.fail("IPv6 扩展首部数量超过上限");
                return;
            }
            if next == 0 && cursor != o + 40 {
                self.fail("Hop-by-Hop 首部必须紧随 IPv6 基本首部");
                return;
            }
            if !self.has(cursor, 2, end) {
                self.fail("IPv6 扩展首部被截断");
                return;
            }
            let kind = next;
            let n = if kind == 44 {
                8
            } else if kind == 51 {
                (self.b[cursor + 1] as usize + 2) * 4
            } else {
                (self.b[cursor + 1] as usize + 1) * 8
            };
            if (kind == 51 && n < 12) || !self.has(cursor, n, end) {
                self.fail("IPv6 扩展首部长度异常或被截断");
                return;
            }
            let name = match kind {
                0 => "Hop-by-Hop",
                43 => "Routing",
                44 => "Fragment",
                60 => "Destination Options",
                _ => "AH",
            };
            let mut ext = field(
                &format!("IPv6 {name}"),
                format!("{name} 扩展首部"),
                cursor,
                n,
            );
            next = self.b[cursor];
            ext.children.push(field("下一首部", next, cursor, 1));
            if kind == 44 {
                if seen_fragment {
                    self.fail("重复 IPv6 分片首部");
                    return;
                }
                seen_fragment = true;
                let bits = u16_at(self.b, cursor + 2);
                let offset = bits >> 3;
                fragmented = bits & 1 != 0;
                ext.children.extend([
                    field("片偏移", format!("{offset} * 8 字节"), cursor + 2, 2),
                    field("更多分片 M", u8::from(fragmented), cursor + 2, 2),
                    field("标识", hex(u32_at(self.b, cursor + 4), 8), cursor + 4, 4),
                ]);
                self.push(ext);
                if offset != 0 || fragmented {
                    self.warn("IPv6 分片; 不进行重组")
                }
                if offset != 0 {
                    self.s.summary = format!("IPv6 非首片  偏移 {}", offset as usize * 8);
                    return;
                }
            } else {
                ext.children
                    .push(field("首部长度", format!("{n} 字节"), cursor + 1, 1));
                match kind {
                    0 | 60 => self.ipv6_options(&mut ext, cursor + 2, cursor + n),
                    43 => ext.children.extend([
                        field("路由类型", self.b[cursor + 2], cursor + 2, 1),
                        field("剩余段数", self.b[cursor + 3], cursor + 3, 1),
                        field("类型相关数据", format!("{} 字节", n - 4), cursor + 4, n - 4),
                    ]),
                    _ => {
                        ext.children.extend([
                            field("SPI", hex(u32_at(self.b, cursor + 4), 8), cursor + 4, 4),
                            field("序列号", u32_at(self.b, cursor + 8), cursor + 8, 4),
                        ]);
                        if n > 12 {
                            ext.children.push(field(
                                "完整性校验值",
                                format!("{} 字节（未验证）", n - 12),
                                cursor + 12,
                                n - 12,
                            ));
                        }
                    }
                }
                self.push(ext);
                if !self.s.error.is_empty() {
                    return;
                }
            }
            cursor += n;
        }
        match next {
            6 => self.tcp(
                cursor,
                end,
                false,
                !fragmented && payload <= self.b.len() - o - 40,
            ),
            17 => self.udp(cursor, end, fragmented),
            58 => self.icmpv6(cursor, end, hop),
            59 => self.s.summary = "IPv6  无下一首部".into(),
            50 => {
                self.s.summary = "IPv6  ESP 加密载荷".into();
                self.warn("ESP 加密数据不解密，不推断上层协议");
                if !self.has(cursor, 8, end) {
                    self.fail("ESP 首部被截断")
                } else {
                    let mut esp = field("ESP", "封装安全载荷（未解密）", cursor, end - cursor);
                    esp.children = vec![
                        field("SPI", hex(u32_at(self.b, cursor), 8), cursor, 4),
                        field("序列号", u32_at(self.b, cursor + 4), cursor + 4, 4),
                    ];
                    self.push(esp)
                }
            }
            _ => {
                self.s.summary = format!("IPv6  未解析的下一首部 {next}");
                self.warn("不支持的 IPv6 上层协议; 保留原始字节")
            }
        }
    }
    fn ipv6_options(&mut self, g: &mut Field, mut o: usize, end: usize) {
        while o < end {
            if self.b[o] == 0 {
                let start = o;
                while o < end && self.b[o] == 0 {
                    o += 1;
                }
                g.children.push(field("Pad1", "填充", start, o - start));
                continue;
            }
            if !self.has(o, 2, end) {
                self.fail("IPv6 选项首部被截断");
                return;
            }
            let n = self.b[o + 1] as usize + 2;
            if !self.has(o, n, end) {
                self.fail("IPv6 选项长度超过扩展首部");
                return;
            }
            let mut opt = field("选项", format!("类型 {}", hex(self.b[o], 2)), o, n);
            opt.children = vec![
                field("类型", hex(self.b[o], 2), o, 1),
                field("数据长度", self.b[o + 1], o + 1, 1),
            ];
            if n > 2 {
                opt.children
                    .push(field("选项数据", format!("{} 字节", n - 2), o + 2, n - 2));
            }
            g.children.push(opt);
            o += n;
        }
    }
}
