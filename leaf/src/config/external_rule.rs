use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    io::BufReader,
    path::Path,
};

use anyhow::anyhow;
use anyhow::Result;

use super::{geosite, internal};

#[derive(Default)]
pub struct ExternalRuleCache {
    site_files: HashMap<String, BTreeMap<String, Vec<geosite::Domain>>>,
}

impl ExternalRuleCache {
    fn site_groups(&mut self, file: &str) -> Result<&BTreeMap<String, Vec<geosite::Domain>>> {
        if !self.site_files.contains_key(file) {
            self.site_files
                .insert(file.to_owned(), load_site_file(file)?);
        }
        Ok(self.site_files.get(file).expect("inserted above"))
    }
}

pub fn load_file_or_default(filter: &str, default: &str) -> Result<(String, String)> {
    let parts: Vec<&str> = filter.split(':').collect();
    let (file, code) = if parts.len() == 3 {
        let path = if Path::new(parts[1]).is_absolute() {
            parts[1].to_string()
        } else {
            let asset_loc = Path::new(&*crate::option::ASSET_LOCATION);
            asset_loc.join(parts[1]).to_string_lossy().to_string()
        };
        (path, parts[2].to_string())
    } else if parts.len() == 2 {
        let asset_loc = Path::new(&*crate::option::ASSET_LOCATION);
        let path = asset_loc.join(default).to_string_lossy().to_string();
        (path, parts[1].to_string())
    } else {
        return Err(anyhow!("invalid external rule: {}", filter));
    };
    Ok((file, code))
}

pub fn load_mmdb_rule(filter: &str) -> Result<(String, String)> {
    load_file_or_default(filter, "geo.mmdb")
}

pub fn load_site_rule(filter: &str) -> Result<(String, String)> {
    load_file_or_default(filter, "site.dat")
}

pub fn add_external_rules(
    rule: &mut internal::router::Rule,
    ext_externals: &[String],
) -> Result<()> {
    add_external_rules_cached(rule, ext_externals, &mut ExternalRuleCache::default())
}

pub fn add_external_rules_cached(
    rule: &mut internal::router::Rule,
    ext_externals: &[String],
    cache: &mut ExternalRuleCache,
) -> Result<()> {
    let mut site_groups = BTreeMap::<String, BTreeSet<String>>::new();
    let mut first_error = None;
    for ext_external in ext_externals {
        if ext_external.starts_with("mmdb") {
            let (file, code) = match load_mmdb_rule(ext_external) {
                Ok(value) => value,
                Err(error) => {
                    first_error.get_or_insert_with(|| anyhow!("load mmdb rule failed: {}", error));
                    continue;
                }
            };
            let mut mmdb = internal::router::rule::Mmdb::new();
            mmdb.file = file;
            mmdb.country_code = code;
            rule.mmdbs.push(mmdb);
        } else if ext_external.starts_with("site") {
            let (file, code) = match load_site_rule(ext_external) {
                Ok(value) => value,
                Err(error) => {
                    first_error.get_or_insert_with(|| anyhow!("load site rule failed: {}", error));
                    continue;
                }
            };
            site_groups
                .entry(file)
                .or_default()
                .insert(code.to_ascii_uppercase());
        }
    }

    for (file, requested) in site_groups {
        let result = add_site_groups(rule, &file, &requested, cache);
        if let Err(error) = result {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn add_site_groups(
    rule: &mut internal::router::Rule,
    file: &str,
    requested: &BTreeSet<String>,
    cache: &mut ExternalRuleCache,
) -> Result<()> {
    let site_groups = cache.site_groups(file)?;
    for code in requested {
        let Some(domains) = site_groups.get(code) else {
            println!(
                "load external rule warning: site category [{}] not found in [{}]",
                code, file
            );
            continue;
        };
        let before = rule.domains.len();
        for domain in domains {
            let mut domain_rule = match domain.type_.unwrap() {
                geosite::domain::Type::Plain => {
                    let mut d = internal::router::rule::Domain::new();
                    d.type_ =
                        protobuf::EnumOrUnknown::new(internal::router::rule::domain::Type::PLAIN);
                    d
                }
                geosite::domain::Type::Domain => {
                    let mut d = internal::router::rule::Domain::new();
                    d.type_ =
                        protobuf::EnumOrUnknown::new(internal::router::rule::domain::Type::DOMAIN);
                    d
                }
                geosite::domain::Type::Full => {
                    let mut d = internal::router::rule::Domain::new();
                    d.type_ =
                        protobuf::EnumOrUnknown::new(internal::router::rule::domain::Type::FULL);
                    d
                }
                geosite::domain::Type::Regex => {
                    let mut d = internal::router::rule::Domain::new();
                    d.type_ =
                        protobuf::EnumOrUnknown::new(internal::router::rule::domain::Type::REGEX);
                    d
                }
            };
            domain_rule.value = domain.value.clone();
            rule.domains.push(domain_rule);
        }
        println!(
            "loaded {} domain rules from [{}] for tag [{}]",
            rule.domains.len() - before,
            file,
            code
        );
    }
    Ok(())
}

fn load_site_file(file: &str) -> Result<BTreeMap<String, Vec<geosite::Domain>>> {
    // Mihomo caches decoded GeoSite lists by category. Keep this cache scoped to one config
    // conversion so reloads cannot retain stale data after the file is replaced.
    let mut groups = BTreeMap::new();
    let mut reader = BufReader::with_capacity(2048, File::open(&file)?);
    let mut input = protobuf::CodedInputStream::new(&mut reader);
    while !input.eof()? {
        let _ = input.read_raw_byte()?; // skip
        let site_group = input.read_message::<geosite::SiteGroup>()?;
        let code = site_group.tag.to_ascii_uppercase();
        groups.entry(code).or_insert(site_group.domain);
    }
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use protobuf::CodedOutputStream;

    use super::*;

    fn site_group(tag: &str, kind: geosite::domain::Type, value: &str) -> geosite::SiteGroup {
        let mut domain = geosite::Domain::new();
        domain.type_ = protobuf::EnumOrUnknown::new(kind);
        domain.value = value.to_owned();
        let mut group = geosite::SiteGroup::new();
        group.tag = tag.to_owned();
        group.domain.push(domain);
        group
    }

    #[test]
    fn loads_multiple_site_categories_in_one_pass_and_preserves_regex() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("leaf-geosite-{}-{nonce}.dat", std::process::id()));
        let mut encoded = Vec::new();
        {
            let mut output = CodedOutputStream::vec(&mut encoded);
            output
                .write_message(
                    1,
                    &site_group("ALPHA", geosite::domain::Type::Domain, "alpha.example"),
                )
                .unwrap();
            output
                .write_message(
                    1,
                    &site_group(
                        "BETA",
                        geosite::domain::Type::Regex,
                        r"^api-[0-9]+\.beta\.example$",
                    ),
                )
                .unwrap();
            output.flush().unwrap();
        }
        std::fs::write(&path, encoded).unwrap();

        let selectors = vec![
            format!("site:{}:alpha", path.display()),
            format!("site:{}:beta", path.display()),
        ];
        let mut rule = internal::router::Rule::new();
        add_external_rules(&mut rule, &selectors).unwrap();

        assert_eq!(rule.domains.len(), 2);
        assert_eq!(
            rule.domains[0].type_.unwrap(),
            internal::router::rule::domain::Type::DOMAIN
        );
        assert_eq!(
            rule.domains[1].type_.unwrap(),
            internal::router::rule::domain::Type::REGEX
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn reuses_a_decoded_site_file_across_compiled_rules() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "leaf-geosite-cache-{}-{nonce}.dat",
            std::process::id()
        ));
        let mut encoded = Vec::new();
        {
            let mut output = CodedOutputStream::vec(&mut encoded);
            output
                .write_message(
                    1,
                    &site_group("ALPHA", geosite::domain::Type::Domain, "alpha.example"),
                )
                .unwrap();
            output
                .write_message(
                    1,
                    &site_group("BETA", geosite::domain::Type::Plain, "beta-keyword"),
                )
                .unwrap();
            output.flush().unwrap();
        }
        std::fs::write(&path, encoded).unwrap();

        let mut cache = ExternalRuleCache::default();
        let mut alpha = internal::router::Rule::new();
        add_external_rules_cached(
            &mut alpha,
            &[format!("site:{}:alpha", path.display())],
            &mut cache,
        )
        .unwrap();
        std::fs::remove_file(&path).unwrap();

        let mut beta = internal::router::Rule::new();
        add_external_rules_cached(
            &mut beta,
            &[format!("site:{}:beta", path.display())],
            &mut cache,
        )
        .unwrap();
        assert_eq!(alpha.domains[0].value, "alpha.example");
        assert_eq!(beta.domains[0].value, "beta-keyword");
    }
}
