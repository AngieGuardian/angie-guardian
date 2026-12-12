// Angie Guardian — WAF + proof-of-work bot firewall for Angie.
// Copyright (C) 2026 Melroy van den Berg
// SPDX-License-Identifier: AGPL-3.0-or-later

package waf

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func loadCommonRules(t *testing.T) *RuleSet {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/rules-common.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := CompileRules(raw, "common rules")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestCommonRulesDeploymentParity(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/rules-common.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dockerRaw, err := os.ReadFile("../../deploy/docker/rules-common.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, dockerRaw) {
		t.Fatal("native and Docker common rules differ")
	}
}

func TestCommonRulesDisclosureProbes(t *testing.T) {
	rs := loadCommonRules(t)
	for _, group := range []struct {
		id    string
		paths []string
	}{
		{"cloud-credentials-probe", []string{
			"/aws.json", "/google-service-account.json", "/service-account.json",
			"/gcp-credentials.json", "/gcp-key.json", "/creds.json",
			"/sa.json", "/gcp-sa.json", "/credentials.json", "/google-credentials.json",
			"/google-key.json", "/application_default_credentials.json",
			"/firebase-adminsdk.json", "/nested/firebase-key.json", "/SA.JSON/download",
		}},
		{"database-backup-probe", []string{
			"/dump.sql", "/info.php", "/phpinfo.php", "/nested/phpinfo.php.bak",
			"/phpinfo", "/php-info.php", "/phpversion.php", "/_phpinfo.php",
			"/old_phpinfo.php", "/pinfo.php", "/server-info.php.old",
			"/server-status.php.save", "/pinfo.php~", "/_profiler/phpinfo",
			"/_environment", "/webroot/index.php/_environment/details",
		}},
		{"", []string{
			"/info", "/test.php", "/api/data.json", "/credentials.jsonp",
			"/my-service-account.json", "/phpversion.phpx", "/_environmental",
			"/nested/_environment", "/_profiler/phpinformation",
			"/phpinformation", "/phpinfo.txt", "/credentials.json.bak",
		}},
	} {
		for _, path := range group.paths {
			t.Run(path, func(t *testing.T) {
				r := rs.Match(&MatchInput{Path: strings.ToLower(path)})
				if group.id == "" {
					if r != nil {
						t.Fatalf("matched %s, want no match", r.ID)
					}
					return
				}
				if r == nil || r.ID != group.id || r.Action != ActionBlock {
					t.Fatalf("matched %+v, want %s/block", r, group.id)
				}
			})
		}
	}
}

func TestCommonRulesCredentialFilenameBoundaries(t *testing.T) {
	rs := loadCommonRules(t)
	for _, name := range []string{
		"service-account", "sa", "gcp-sa", "credentials", "google-credentials",
		"google-key", "application_default_credentials", "firebase-adminsdk", "firebase-key",
		"service_account", "firebase-credentials", "firebase-admin",
		"firebase-service-account", "firebaseServiceAccountKey", "gcp-service",
	} {
		for _, prefix := range []string{"", "/nested"} {
			for _, suffix := range []string{"", "/details"} {
				path := prefix + "/" + name + ".json" + suffix
				t.Run(path, func(t *testing.T) {
					assertCommonRule(t, rs, strings.ToUpper(path), "cloud-credentials-probe")
				})
			}
		}
		for _, path := range []string{"/prefix-" + name + ".json", "/" + name + ".jsonp", "/" + name + ".json.bak"} {
			t.Run(path, func(t *testing.T) {
				if r := rs.Match(&MatchInput{Path: path}); r != nil {
					t.Fatalf("matched %s, want no match", r.ID)
				}
			})
		}
	}
}

func TestCommonRulesObservedMaliciousProbes(t *testing.T) {
	rs := loadCommonRules(t)
	groups := []struct {
		id    string
		paths []string
	}{
		{"cloud-credentials-probe", []string{
			"/service_account.json", "/firebase-credentials.json", "/firebase-admin.json",
			"/config/firebase-admin.json", "/firebase-service-account.json",
			"/firebaseServiceAccountKey.json", "/gcp-service.json",
			"/var/run/secrets/kubernetes.io/serviceaccount/token",
		}},
		{"application-config-probe", []string{
			"/config/master.key", "/secrets.json", "/secrets.env", "/config.py",
			"/config/settings.py", "/instance/config.py", "/config/storage.yml",
			"/config/application.properties", "/config/parameters.yml", "/config/prod.exs",
			"/config.toml", "/config.env",
			"/app/etc/env.php", "/config/settings.inc.php", "/sites/default/settings.php",
			"/env.txt", "/config.properties.bak", "/robomongo.json", "/redis.conf",
			"/properties/launchSettings.json", "/config/databases.yml", "/secrets.yaml",
		}},
		{"spring-actuator-probe", []string{
			"/actuator/loggers", "/actuator/mappings", "/actuator/threaddump", "/actuator/beans",
		}},
		{"database-backup-probe", []string{
			"/debug/vars", "/debug/pprof", "/debug/pprof/cmdline",
			"/debug/default/index", "/debug/default/view/", "/_profiler/open",
			"/storage/logs/laravel.log", "/wp-content/debug.log",
		}},
		{"webshell-probe", []string{
			"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
			"/vendor/phpunit/phpunit/Util/PHP/eval-stdin.php",
		}},
		{"linux-proc-lfi", []string{"/proc/self/cgroup"}},
	}
	for _, group := range groups {
		for _, path := range group.paths {
			t.Run(path, func(t *testing.T) {
				assertCommonRule(t, rs, path, group.id)
			})
		}
	}
	for _, path := range []string{
		"/admin", "/admin/login", "/graphql", "/api/graphql", "/api/config",
		"/api/v1/config", "/config.js", "/resources/config.js", "/firebase-config.json",
		"/firebase.json", "/__/firebase/init.json", "/test.php", "/status.php",
		"/config.jsonp", "/secrets.yml.example", "/secrets.yaml.example", "/web.config.sample",
		"/remote.php/dav/files/user/databases.yml", "/project/-/blob/main/src/Properties/launchSettings.json",
		"/config.yml.example", "/appsettings.json.example", "/composer.locked", "/package-lock.jsonp",
		"/docker-compose.yml.example", "/config/database.yml.example", "/config/smtp.phpx",
		"/settings.php", "/redis.conf.example", "/config.pyx", "/secrets.jsonp",
		"/config/master.keyboard", "/config/storage.ymlp", "/secrets.environment",
		"/debug/varsity", "/debug/pprofile", "/debug/default/indexer", "/_profiler/opening",
		"/storage/logs/laravel.logger", "/wp-content/debug.logger",
		"/proc/self/cgroups", "/proc/self/cgroupish",
		"/var/run/secrets/kubernetes.io/serviceaccount/tokenizer",
		"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.phpx", "/backup.tarball",
		"/backup.rarities", "/backup.tar", "/backup.rar", "/downloads/backup.tar", "/help/debug/pprof",
		"/actuator/loggers-public", "/actuator/mappings.json", "/actuator/beansprout",
	} {
		t.Run("allowed"+path, func(t *testing.T) {
			if r := rs.Match(&MatchInput{Path: strings.ToLower(path)}); r != nil {
				t.Fatalf("matched %s, want no match", r.ID)
			}
		})
	}
}

func TestCommonRulesProcessCgroupQueryProbes(t *testing.T) {
	rs := loadCommonRules(t)
	for _, query := range []string{
		"file=/proc/self/cgroup", "file=file:///proc/123/cgroup",
		"file=../../proc/thread-self/cgroup&download=1",
	} {
		t.Run(query, func(t *testing.T) {
			r := rs.Match(&MatchInput{Path: "/download", Query: query})
			if r == nil || r.ID != "linux-proc-lfi" || r.Action != ActionBlock {
				t.Fatalf("matched %+v, want linux-proc-lfi/block", r)
			}
		})
	}
}

func TestCommonRulesObservedCredentialAndConfigProbes(t *testing.T) {
	rs := loadCommonRules(t)
	groups := []struct {
		id    string
		paths []string
	}{
		{"dotfile-probe", []string{
			"/.git-credentials", "/.composer/auth.json", "/.config/gh/hosts.yml",
		}},
		{"cloud-credentials-probe", []string{
			"/serviceAccountKey.json", "/gc-service.json", "/rclone.conf",
			"/credentials.ini", "/sendgrid.env", "/ses.env",
		}},
		{"application-config-probe", []string{
			"/secrets.yaml", "/secrets.yml", "/config/secrets.yaml", "/config/secrets.yml",
			"/properties/launchSettings.json", "/launchSettings.json", "/redis.conf", "/databases.yml",
			"/config/databases.yaml", "/env.txt", "/robomongo.json", "/config/settings.inc.php",
			"/app/etc/env.php", "/sites/default/settings.php",
			"/compose.yaml", "/compose.yml", "/serverless.yaml",
			"/appsettings.Production.json", "/config/database.json",
			"/config/environment.json", "/config/settings.local.yml",
		}},
		{"database-backup-probe", []string{"/php_info.php"}},
		{"webshell-probe", []string{"/webshell.php"}},
	}
	for _, group := range groups {
		for _, path := range group.paths {
			for _, suffix := range []string{"", "/details", ".bak", ".old", ".save", "~"} {
				probePath := path + suffix
				t.Run(probePath, func(t *testing.T) {
					assertCommonRule(t, rs, strings.ToUpper(probePath), group.id)
				})
			}
		}
	}
	// Repository browsers legitimately expose these filenames. None of the new
	// root-only rules may turn a source view or download into an IP ban.
	for _, group := range groups {
		for _, path := range group.paths {
			for _, route := range []string{"blob", "raw", "blame", "edit", "commits"} {
				path := "/melroy/project/-/" + route + "/main" + path
				t.Run("repository"+path, func(t *testing.T) {
					if r := rs.Match(&MatchInput{Path: strings.ToLower(path)}); r != nil {
						t.Fatalf("matched %s, want no match", r.ID)
					}
				})
			}
		}
	}
	for _, path := range []string{
		"/nested/compose.yaml", "/nested/rclone.conf", "/nested/php_info.php",
		"/.git-credentials-help", "/.composer/auth.jsonp", "/.config/gh/hosts.ymlp",
		"/serviceAccountKey.jsonp", "/prefix-gc-service.json", "/rclone.confetti",
		"/credentials.initial", "/sendgrid.environment", "/ses.envoy",
		"/compose.yaml-example", "/compose.ymlp", "/serverless.yaml-docs",
		"/appsettings.production.jsonp", "/config/database.jsonp",
		"/config/environment.jsonp", "/config/settings.local.ymlp",
		"/php_info.phpx", "/webshell.phpx", "/test.php", "/i.php", "/pi.php",
		"/p.php", "/debug.php", "/info", "/firebase.json", "/google-services.json",
		"/config.js", "/manifest.json", "/openapi.json", "/wp-json/batch/v1",
		"/dav/projects/10/", "/remote.php/dav/files/user/",
		"/remote.php/dav/files/user/secrets.yaml", "/remote.php/dav/files/user/config/secrets.yml",
		"/melroy/project.git/info/refs", "/project/-/archive/main/project-main.tar",
	} {
		t.Run("allowed"+path, func(t *testing.T) {
			if r := rs.Match(&MatchInput{Path: strings.ToLower(path)}); r != nil {
				t.Fatalf("matched %s, want no match", r.ID)
			}
		})
	}
}

func TestCommonConfigFilenameBoundaries(t *testing.T) {
	rs := loadCommonRules(t)
	for _, name := range []string{
		"docker-compose", "docker-compose.override.yml", "docker-compose.dev.yml",
		"config.json", "config.inc.php",
		"config.php.bak", "config.php.old", "serverless.json", "serverless.yml", "amplify.yml",
		"appsettings.json", "appsettings.development.json", "config.yaml", "config.yml",
		"application.yml", "config/database.yml", "config/mail.php", "config/smtp.php",
		"web.config", "composer.lock", "package-lock.json", "yarn.lock",
	} {
		for _, prefix := range []string{"/", "/nested/"} {
			for _, suffix := range []string{"", "/details", ".bak", ".old", ".save", "~"} {
				assertCommonRule(t, rs, prefix+name+suffix, "application-config-probe")
			}
		}
	}
}

// These expectations preserve substring coverage as well as exact filenames.
// Replacing keywords with bounded regexes must not silently lose suffixes.
func TestCommonRulesDeduplicationCoverage(t *testing.T) {
	rs := loadCommonRules(t)
	groups := []struct {
		id    string
		paths []string
	}{
		{"dotfile-probe", []string{
			"/.env", "/.env.local", "/.env.production", "/.env.staging",
			"/.env.backup", "/.env.old", "/.env.save", "/.env.dev",
			"/.docker", "/.dockercfg",
		}},
		{"cloud-credentials-probe", []string{
			"/terraform.tfstate", "/terraform.tfstate.backup",
			"/privatekey", "/privatekey.json",
		}},
		{"database-backup-probe", []string{"/phpinfo.php", "/info.php"}},
	}
	for _, group := range groups {
		for _, path := range group.paths {
			for _, prefix := range []string{"", "/nested"} {
				for _, suffix := range []string{"", "/details", ".bak", ".old", ".save", "~", ".txt", "123"} {
					path := prefix + path + suffix
					t.Run(path, func(t *testing.T) {
						assertCommonRule(t, rs, path, group.id)
					})
				}
			}
		}
	}

	// Bare phpinfo and profiler routes still require regex coverage after
	// removing the phpinfo.php alternative or the dedicated profiler regex.
	for _, path := range []string{"/phpinfo", "/nested/phpinfo", "/_profiler/phpinfo"} {
		for _, suffix := range []string{"", "/details", ".bak", ".old", ".save", "~"} {
			path := path + suffix
			t.Run(path, func(t *testing.T) {
				assertCommonRule(t, rs, path, "database-backup-probe")
			})
		}
	}
}

func assertCommonRule(t *testing.T, rs *RuleSet, path, id string) {
	t.Helper()
	r := rs.Match(&MatchInput{Path: strings.ToLower(path)})
	if r == nil || r.ID != id || r.Action != ActionBlock {
		t.Fatalf("matched %+v, want %s/block", r, id)
	}
}
