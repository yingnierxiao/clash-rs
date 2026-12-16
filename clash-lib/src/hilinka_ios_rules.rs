use std::borrow::Cow;

/// iOS 的不可变域名后缀索引；连续存储，避免 Radix Trie 为每个节点分配堆对象。
/// 查询逐级检查完整标签边界，保留大小写、根域和子域的匹配语义。
#[derive(Default)]
pub struct DomainSuffixIndex {
    domains: Vec<Box<str>>,
}

impl DomainSuffixIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, domain: &str, _: ()) {
        self.domains.push(
            domain
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase()
                .into_boxed_str(),
        );
    }

    /// provider 发布前一次性排序；发布后只读，不在连接查询路径重建索引。
    pub fn finish(&mut self) {
        self.domains.sort_unstable();
        self.domains.dedup();
        self.domains.shrink_to_fit();
    }

    pub fn search(&self, domain: &str) -> Option<&()> {
        let domain = domain.trim().trim_start_matches('.').trim_end_matches('.');
        let domain = if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(domain.to_ascii_lowercase())
        } else {
            Cow::Borrowed(domain)
        };
        let mut suffix = domain.as_ref();
        loop {
            if self
                .domains
                .binary_search_by(|entry| entry.as_ref().cmp(suffix))
                .is_ok()
            {
                return Some(&());
            }
            suffix = &suffix[suffix.find('.')? + 1..];
        }
    }
}
