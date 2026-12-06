// 节点名称由本地生成器写入订阅专属扩展。
function main(config, profileName) {
  var standard = __ENVGUARD_POLICY__;
  var choices = __ENVGUARD_CHOICES__;
  var types = __ENVGUARD_TYPES__;
  var roles = ["🛡️ AI保护", "环境通·Google", "环境通·通用", "环境通·广告", "环境通·直连", "环境通·默认"];
  function combine(first, rest) {
    return first.concat(Array.isArray(rest) ? rest : []).filter(function (x, i, a) { return a.indexOf(x) === i; });
  }
  function group(name, members) { return {name: name, type: "select", proxies: members}; }
  try {
    var nodes = Array.isArray(config.proxies) ? config.proxies : [];
    var oldGroups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
    if (nodes.concat(oldGroups).some(function (item) { return item && roles.indexOf(item.name) >= 0; })) {
      config.rules = ["MATCH,REJECT"];
      return config;
    }
    function approved(names) {
      var found = names.filter(function (name) {
        var matching = nodes.filter(function (p) { return p && p.name === name; });
        return matching.length === 1 && matching[0].server && !matching[0]["dialer-proxy"] &&
          types.indexOf(matching[0].type) >= 0 && !oldGroups.some(function (g) { return g && g.name === name; });
      });
      return found.length ? found : ["REJECT"];
    }
    config["proxy-groups"] = [group(roles[0], approved(choices.ai)), group(roles[1], approved(choices.google)),
      group(roles[2], approved(choices.general)), group(roles[3], ["REJECT", "DIRECT"]),
      group(roles[4], ["DIRECT"]), group(roles[5], [roles[2], roles[4]])].concat(oldGroups);
    config.rules = standard.rules.slice();
    var dns = config.dns || {};
    Object.keys(standard.dns).forEach(function (k) { dns[k] = standard.dns[k]; });
    // 新机场自己的解析分流和私有域名例外继续来自该订阅。白名单模式与这里的排除清单含义相反。
    if (dns["fake-ip-filter-mode"] && dns["fake-ip-filter-mode"] !== "blacklist") {
      config.rules = ["MATCH,REJECT"];
      return config;
    }
    dns["fake-ip-filter"] = combine(standard.commonFakeIpFilters, dns["fake-ip-filter"]);
    delete dns.fallback;
    delete dns["fallback-filter"];
    config.dns = dns;
    var oldSniffer = config.sniffer || {};
    config.sniffer = standard.sniffer;
    config.sniffer["skip-domain"] = combine(standard.sniffer["skip-domain"], oldSniffer["skip-domain"]);
    var tun = config.tun || {};
    Object.keys(standard.tun).forEach(function (k) { tun[k] = standard.tun[k]; });
    config.tun = tun;
    return config;
  } catch (error) {
    // 订阅结构损坏时，让该配置拒绝流量，等待用户重新绑定。
    return {mode: "rule", rules: ["MATCH,REJECT"]};
  }
}
