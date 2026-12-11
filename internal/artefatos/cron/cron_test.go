package cron

import (
	"reflect"
	"testing"
)

func TestInterpretar(t *testing.T) {
	casos := []struct {
		linha   string
		f       Formato
		usuario string
		comando string
		ok      bool
	}{
		{"*/5 * * * * /usr/local/bin/atualiza.sh", DeUsuario, "", "/usr/local/bin/atualiza.sh", true},
		{"17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly", DeSistema, "root", "cd / && run-parts --report /etc/cron.hourly", true},
		{"@reboot /opt/app/sobe.sh", DeUsuario, "", "/opt/app/sobe.sh", true},
		{"@daily www-data /usr/bin/php /var/www/cron.php", DeSistema, "www-data", "/usr/bin/php /var/www/cron.php", true},
		{"1\t5\tcron.daily\trun-parts --report /etc/cron.daily", Anacron, "", "run-parts --report /etc/cron.daily", true},
		{"0 1 * * * /bin/data.sh +\\%F%corpo", DeUsuario, "", "/bin/data.sh +\\%F", true},
		{"# comentário", DeUsuario, "", "", false},
		{"MAILTO=root", DeSistema, "", "", false},
		{"PATH = /usr/bin", DeUsuario, "", "", false},
		{"* * * *", DeUsuario, "", "", false},
		{"* * * * * root", DeSistema, "", "", false},
		{"", DeUsuario, "", "", false},
	}
	for _, c := range casos {
		l, ok := Interpretar(c.linha, c.f)
		if ok != c.ok || l.Usuario != c.usuario || l.Comando != c.comando {
			t.Errorf("%q => %+v %v; esperado %q %q %v", c.linha, l, ok, c.usuario, c.comando, c.ok)
		}
	}
}

func TestAlvos(t *testing.T) {
	casos := map[string][]string{
		"/usr/local/bin/atualiza.sh":                                         {"/usr/local/bin/atualiza.sh"},
		"/usr/local/bin/atualiza.sh >/dev/null 2>&1":                         {"/usr/local/bin/atualiza.sh"},
		"bash /tmp/.x/roda.sh":                                               {"/tmp/.x/roda.sh"},
		"/bin/bash -c '/dev/shm/a.sh arg'":                                   {"/dev/shm/a.sh"},
		"sudo -u www-data /usr/bin/php /var/www/artisan schedule:run":        {"/var/www/artisan"},
		"nice -n 10 timeout 30 /opt/app/job":                                 {"/opt/app/job"},
		"flock -n /tmp/job.lock /opt/app/job":                                {"/opt/app/job"},
		"/usr/bin/flock -n /tmp/job.lock python3 /opt/app/job.py /tmp":       {"/opt/app/job.py"},
		"cd / && run-parts --report /etc/cron.hourly":                        nil,
		"find /tmp -type f -mtime +7 -delete":                                nil,
		"tar czf /tmp/copia.tgz /etc":                                        nil,
		"logrotate /etc/logrotate.conf > /tmp/saida.log":                     nil,
		"python3 -c 'print(1)' > /tmp/x":                                     nil,
		"[ -x /tmp/k ] && /tmp/k":                                            {"/tmp/k"},
		"test -x /usr/sbin/anacron || ( cd / && run-parts /etc/cron.daily )": nil,
		"VAR=1 /opt/a; /opt/b | /opt/c; /opt/a":                              {"/opt/a", "/opt/b", "/opt/c"},
		"~/bin/copia.sh":                                                     {"~/bin/copia.sh"},
		". $HOME/.perfil; $HOME/roda":                                        {"$HOME/.perfil", "$HOME/roda"},
		"/usr/bin/env bash":                                                  {"/usr/bin/env"},
		"":                                                                   nil,
		"> /tmp/x":                                                           nil,
	}
	for cmd, quer := range casos {
		if tem := Alvos(cmd); !reflect.DeepEqual(tem, quer) {
			t.Errorf("%q => %v, esperado %v", cmd, tem, quer)
		}
	}
}

func TestFormatoDe(t *testing.T) {
	casos := map[string]struct {
		f  Formato
		ok bool
	}{
		"/etc/crontab":                       {DeSistema, true},
		"arquivos/etc/cron.d/php":            {DeSistema, true},
		"arquivos/var/spool/cron/crontabs/u": {DeUsuario, true},
		"/var/spool/cron/root":               {DeUsuario, true},
		"/etc/anacrontab":                    {Anacron, true},
		"/etc/cron.daily/logrotate":          {0, false},
	}
	for c, q := range casos {
		if f, ok := FormatoDe(c); f != q.f || ok != q.ok {
			t.Errorf("%s => %v %v", c, f, ok)
		}
	}
}

func FuzzAlvos(f *testing.F) {
	f.Add("*/5 * * * * root bash -c '/tmp/x' % a")
	f.Add("@reboot flock -n /a /b")
	f.Fuzz(func(t *testing.T, s string) {
		for _, fo := range []Formato{DeUsuario, DeSistema, Anacron} {
			if l, ok := Interpretar(s, fo); ok {
				Alvos(l.Comando)
			}
		}
	})
}
