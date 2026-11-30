# Laboratório Avaliativo 3 — Investigação de Incidente Linux

**Curso:** Reskilling

**Módulo:** Linux e Cibersegurança

**Ambiente:** TryHackMe — Linux Logging for SOC

**Tarefas avaliadas:** 2, 3 e 4

**Formador:** Péricles Borges

---

## 1. Resumo executivo

A preencher após a investigação.

## 2. Formato de Registo

### 2.1. Que domínio de servidor de hora é que a VM contactou para sincronizar a sua hora?

#### Comando:
ls -la
grep -iE "timesync|ntp|chrony|clock" /var/log/syslog

#### Resultado:
ntp.ubuntu.com

#### Ficheiro:

 2026-11-30T00:13:28.239929+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 91.189.91.157:123 (ntp.ubuntu.com).
2026-11-30T00:13:38.490008+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.56:123 (nt.ubuntu.com).
2026-11-30T00:13:48.739984+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.57:123 (nt.ubuntu.com).
2026-11-30T00:13:58.990251+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.58:123 (nt.ubuntu.com).
2026-11-30T00:14:41.489979+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 91.189.91.157:123 (ntp.ubuntu.com).
2026-11-30T00:14:51.740322+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.56:123 (nt.ubuntu.com).
2026-11-30T00:15:01.989969+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.57:123 (nt.ubuntu.com).
2026-11-30T00:15:12.239968+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.58:123 (nt.ubuntu.com).
2026-11-30T00:16:26.740016+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.56:123 (nt.ubuntu.com).
2026-11-30T00:16:36.989969+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 91.189.91.157:123 (ntp.ubuntu.com).
2026-11-30T00:16:47.240038+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.58:123 (nt.ubuntu.com).
2026-11-30T00:16:57.489935+00:00 thm-vm systemd-timesyncd[261]: Timed out waiting for reply from 185.125.190.57:123 (nt.ubuntu.com).

### 2.2. Qual é a mensagem do kernel proveniente do Yama em /var/log/syslog?

#### Comando:
 grep -i "yama" /var/log/syslog

#### Resultado:
Becoming mindful

#### Ficheiro:
2025-08-13T13:41:48.176648+00:00 thm-vm kernel: LSM: initializing lsm=lockdown,capability,landlock,yama,apparmor,ima,evm
2025-08-13T13:41:48.176653+00:00 thm-vm kernel: Yama: becoming mindful.
2025-08-13T13:57:19.908951+00:00 thm-vm kernel: LSM: initializing lsm=lockdown,capability,landlock,yama,apparmor,ima,evm
2025-08-13T13:57:19.908956+00:00 thm-vm kernel: Yama: becoming mindful.
2025-08-28T14:02:07.691518+00:00 thm-vm kernel: LSM: initializing lsm=lockdown,capability,landlock,yama,apparmor,ima,evm
2025-08-28T14:02:07.691523+00:00 thm-vm kernel: Yama: becoming mindful.
2025-09-09T13:45:41.659295+00:00 thm-vm kernel: LSM: initializing lsm=lockdown,capability,landlock,yama,apparmor,ima,evm
2025-09-09T13:45:41.659300+00:00 thm-vm kernel: Yama: becoming mindful.
2026-11-30T00:13:23.167704+00:00 thm-vm kernel: LSM: initializing lsm=lockdown,capability,landlock,yama,apparmor,ima,evm
2026-11-30T00:13:23.167709+00:00 thm-vm kernel: Yama: becoming mindful

## 3. Registos de Autenticação

### 3.1. Que endereço IP falhou o início de sessão em vários utilizadores via SSH?

#### Comando:
 grep "sshd.*Failed password" /var/log/auth.log
 grep "sshd.*Failed password" /var/log/auth.log | awk '{for(i=1;i<=NF;i++){if($i=="for")user=$(i+1);if($i=="from")ip=$(i+1)} print ip, user}' | sort | uniq -c | sort -nr

#### Resultado:
10.14.94.82

#### Ficheiro:
ubuntu@thm-vm:~$ grep "sshd.*Failed password" /var/log/auth.log
2025-08-13T15:56:18.903048+00:00 thm-vm sshd[1176]: Failed password for root from 10.14.94.82 port 57696 ssh2
2025-08-13T15:56:31.754409+00:00 thm-vm sshd[1192]: Failed password for invalid user admin from 10.14.94.82 port 57697 ssh2
2025-08-13T15:56:36.311951+00:00 thm-vm sshd[1192]: Failed password for invalid user admin from 10.14.94.82 port 57697 ssh2
2025-08-13T15:56:47.119851+00:00 thm-vm sshd[1194]: Failed password for invalid user support from 10.14.94.82 port 57698 ssh2
2025-08-13T15:56:51.194083+00:00 thm-vm sshd[1194]: Failed password for invalid user support from 10.14.94.82 port 57698 ssh2
2025-08-13T15:57:01.783976+00:00 thm-vm sshd[1196]: Failed password for root from 10.14.94.82 port 57700 ssh2
 
A preencher.

### 3.2. Que utilizador foi criado e adicionado ao grupo "sudo"?

#### Comando:
grep -E "useradd|adduser|groupadd|usermod|to group sudo" /var/log/auth.log

#### Resultado:
name=xerxes

#### Ficheiro:
ubuntu@thm-vm:~$ grep -E "useradd|adduser|groupadd|usermod|to group sudo" /var/log/auth.log
2025-08-13T18:04:10.580438+00:00 thm-vm useradd[1451]: new group: name=xerxes, GID=1001
2025-08-13T18:04:10.580683+00:00 thm-vm useradd[1451]: new user: name=xerxes, UID=1001, GID=1001, home=/home/xerxes, shell=/bin/sh, from=/dev/pts/1
2025-08-13T18:04:29.425939+00:00 thm-vm usermod[1458]: add 'xerxes' to group 'sudo'
2025-08-13T18:04:29.426146+00:00 thm-vm usermod[1458]: add 'xerxes' to shadow group 'sudo'


### 3.3. Linha temporal

A preencher.

## 4.Registos Genéricos do Sistema

### 4.1. Que versão do unzip estava instalada no sistema?

#### Comando:
 grep -i "unzip" /var/log/apt/history.log /var/log/dpkg.log

#### Resultado:
6.0-28ubuntu4.1

#### Ficheiro:
/var/log/apt/history.log:Commandline: apt install zip unzip
/var/log/apt/history.log:Install: zip:amd64 (3.0-13ubuntu0.2), unzip:amd64 (6.0-28ubuntu4.1)
/var/log/dpkg.log:2025-08-12 16:41:24 install unzip:amd64 <none> 6.0-28ubuntu4.1
/var/log/dpkg.log:2025-08-12 16:41:24 status half-installed unzip:amd64 6.0-28ubuntu4.1
/var/log/dpkg.log:2025-08-12 16:41:25 status unpacked unzip:amd64 6.0-28ubuntu4.1
/var/log/dpkg.log:2025-08-12 16:41:25 configure unzip:amd64 6.0-28ubuntu4.1 <none>
/var/log/dpkg.log:2025-08-12 16:41:25 status unpacked unzip:amd64 6.0-28ubuntu4.1
/var/log/dpkg.log:2025-08-12 16:41:25 status half-configured unzip:amd64 6.0-28ubuntu4.1
/var/log/dpkg.log:2025-08-12 16:41:25 status installed unzip:amd64 6.0-28ubuntu4.1
ubuntu@thm-vm:~$
A preencher.
### 4.2. Qual é a flag que se vê no histórico do bash de um dos utilizadores?
#### Comando:
sudo grep -rn "THM{" /home/*/.bash_history /root/.bash_history 2>/dev/null

#### Resultado:
THM{note_to_remember}

#### Ficheiro:
/root/.bash_history:4:echo "THM{note_to_remember}" >> notes.txt

## 5. Reflexão individual

A preencher.

## 6. Conclusão

A preencher.
