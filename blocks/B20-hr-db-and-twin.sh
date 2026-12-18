# TARGET: mirage
# CHANGE: creates ~/p25/{hr-db,twin,secrets} on mirage, SYNTHETIC salary.csv files, and 2 containers:
#   hr-db 10.10.3.20 (Zone3, the real server) and twin-hr-db 10.10.9.20 (Twins). PostgreSQL 17, statement + connection logging on.
# The DB password is generated into ~/p25/secrets/.env (mode 600) and is never printed.
# Undo: sudo docker rm -f hr-db twin-hr-db ; rm -r ~/p25/hr-db ~/p25/twin
echo "EPOCH=$(date +%s)"
D="sudo -n docker"; B=$HOME/p25; bad=""
mkdir -p $B/hr-db/init $B/twin/init $B/secrets; chmod 700 $B/secrets
[ -s $B/secrets/.env ] || { printf 'POSTGRES_USER=hrapp\nPOSTGRES_DB=hr\nPOSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 12)" > $B/secrets/.env; chmod 600 $B/secrets/.env; }
gen(){ python3 - "$1" "$2" <<'PY'
import random, sys
r = random.Random(int(sys.argv[1]))
first = ["Amal","Bassem","Carla","Dina","Emad","Farah","Gamal","Hana","Ismail","Jana","Karim","Layla","Mazen","Nour","Omar","Rania","Samir","Tala","Usama","Yara"]
last = ["Hassan","Ibrahim","Mansour","Nasser","Saleh","Tawfik","Zaki","Fouad","Kamel","Rizk"]
dept = {"Finance":["Accountant","Finance Manager"],"HR":["HR Officer","HR Manager"],"IT":["Sysadmin","Developer"],"Sales":["Sales Rep","Sales Lead"],"Ops":["Operator","Supervisor"]}
with open(sys.argv[2], "w") as f:
    f.write("emp_id,full_name,department,title,annual_salary\n")
    for i in range(1, 61):
        d = r.choice(list(dept))
        f.write("%d,%s %s,%s,%s,%d\n" % (1000 + i, r.choice(first), r.choice(last), d, r.choice(dept[d]), r.randrange(180, 950) * 100))
PY
}
gen 25 $B/hr-db/salary.csv; gen 26 $B/twin/salary.csv
for d in hr-db twin; do cat > $B/$d/init/01-schema.sql <<'SQL'
CREATE TABLE salaries(emp_id int PRIMARY KEY, full_name text, department text, title text, annual_salary int);
COPY salaries FROM '/data/salary.csv' WITH (FORMAT csv, HEADER true);
SQL
done
run(){ $D rm -f $1 >/dev/null 2>&1
  $D run -d --name $1 --restart unless-stopped --network $3 --ip $2 --env-file $B/secrets/.env \
    -v $B/$4/salary.csv:/data/salary.csv:ro -v $B/$4/init:/docker-entrypoint-initdb.d:ro \
    postgres:17-alpine -c log_connections=on -c log_disconnections=on -c log_statement=all -c 'log_line_prefix=%m %r %u@%d ' >/dev/null && echo "started $1 $2"; }
run hr-db 10.10.3.20 net-zone3 hr-db
run twin-hr-db 10.10.9.20 net-twins twin
for i in $(seq 1 25); do $D exec hr-db pg_isready -h 10.10.3.20 -q && $D exec twin-hr-db pg_isready -h 10.10.9.20 -q && break; sleep 2; done; sleep 2
for n in hr-db twin-hr-db; do
  c=$($D exec $n psql -U hrapp -d hr -tAc "select count(*) from salaries" 2>&1 | tail -1)
  [ "$c" = 60 ] && echo "GATE $n has 60 synthetic rows: PASS" || { echo "GATE $n rows: FAIL ($c)"; bad=1; }
done
PW=$(grep '^POSTGRES_PASSWORD=' $B/secrets/.env | cut -d= -f2)
t(){ $D run --rm --network $2 --ip $3 -e PGPASSWORD="$PW" postgres:17-alpine psql -h $1 -U hrapp -d hr -tAc 'select count(*) from salaries' 2>&1 | tail -1; }
[ "$(t 10.10.3.20 net-zone3 10.10.3.250)" = 60 ] && echo "GATE hr-db reachable over Zone3 network: PASS" || { echo "GATE hr-db network: FAIL"; bad=1; }
[ "$(t 10.10.9.20 net-twins 10.10.9.250)" = 60 ] && echo "GATE twin reachable over Twins network: PASS" || { echo "GATE twin network: FAIL"; bad=1; }
[ -z "$bad" ] && echo "BLOCK RESULT: PASS" || echo "BLOCK RESULT: FAIL"
