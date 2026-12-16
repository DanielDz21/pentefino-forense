package memoria

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const maxDescritores = 65536

// Soquete é um soquete aberto por um processo, lido da tabela de arquivos
// dele na memória.
type Soquete struct {
	PID        int
	Processo   string
	Descritor  int
	Familia    string // "inet", "inet6", "unix", "netlink", "pacote" ou o número
	Tipo       string // "tcp", "udp", "bruto", "fluxo", "datagrama"...
	Estado     string // do TCP: "escuta", "estabelecida"...
	Local      string // endereço local; vazio fora de inet e inet6
	PortaLocal int
	Remoto     string
	PortaRem   int
	Inode      uint64 // o número que aparece em /proc/PID/fd e em /proc/net/tcp
	// RedePrincipal diz se o soquete é do espaço de rede inicial da máquina (o
	// que o /proc/net de fora de contêiner mostra). RedeConhecida diz se deu
	// para saber.
	RedePrincipal, RedeConhecida bool
}

var estadosTCP = map[uint8]string{1: "estabelecida", 2: "abrindo (SYN enviado)", 3: "abrindo (SYN recebido)", 4: "fechando (FIN-WAIT-1)",
	5: "fechando (FIN-WAIT-2)", 6: "fechando (TIME-WAIT)", 7: "fechada", 8: "fechando (CLOSE-WAIT)", 9: "fechando (LAST-ACK)", 10: "escuta", 11: "fechando"}

// Soquetes lê os soquetes de cada processo: percorre a tabela de arquivos
// abertos e fica com os que são soquete. É a visão do kernel, que não passa
// pelo /proc nem pelo ss da máquina viva.
func (k *Kernel) Soquetes(ps []Processo) ([]Soquete, error) {
	var d struct{ files, fdt, max, fd, fop, priv, inode, ino, sk, tipo, fam, est, daddr, saddr, dport, num, proto uint64 }
	var err error
	campo := func(dst *uint64, estrutura, nome string) {
		if err == nil {
			*dst, err = k.desl(estrutura, nome)
		}
	}
	campo(&d.files, "task_struct", "files")
	campo(&d.fdt, "files_struct", "fdt")
	campo(&d.max, "fdtable", "max_fds")
	campo(&d.fd, "fdtable", "fd")
	campo(&d.fop, "file", "f_op")
	campo(&d.priv, "file", "private_data")
	campo(&d.inode, "file", "f_inode")
	campo(&d.ino, "inode", "i_ino")
	campo(&d.sk, "socket", "sk")
	campo(&d.tipo, "socket", "type")
	campo(&d.fam, "sock", "__sk_common.skc_family")
	campo(&d.est, "sock", "__sk_common.skc_state")
	campo(&d.daddr, "sock", "__sk_common.skc_daddr")
	campo(&d.saddr, "sock", "__sk_common.skc_rcv_saddr")
	campo(&d.dport, "sock", "__sk_common.skc_dport")
	campo(&d.num, "sock", "__sk_common.skc_num")
	if err != nil {
		return nil, err
	}
	ops, ok := k.s["socket_file_ops"]
	if !ok {
		return nil, fmt.Errorf("o kallsyms não tem o símbolo socket_file_ops")
	}
	oProto, eProto := k.desl("sock", "sk_protocol")
	oV6d, e6d := k.desl("sock", "__sk_common.skc_v6_daddr")
	oV6s, e6s := k.desl("sock", "__sk_common.skc_v6_rcv_saddr")
	oRede, eRede := k.desl("sock", "__sk_common.skc_net.net")
	redeInicial, temRede := k.s["init_net"]
	var ss []Soquete
	tabelas := map[uint64]bool{} // threads e processos podem dividir a mesma tabela
	for _, p := range ps {
		if p.tarefa == 0 {
			continue
		}
		files, err := k.u64(p.tarefa + d.files)
		if err != nil || !doKernel(files) || tabelas[files] {
			continue
		}
		tabelas[files] = true
		fdt, err := k.u64(files + d.fdt)
		if err != nil || !doKernel(fdt) {
			continue
		}
		max, _ := k.u32(fdt + d.max)
		vet, err := k.u64(fdt + d.fd)
		if err != nil || !doKernel(vet) {
			continue
		}
		if max > maxDescritores {
			max = maxDescritores
		}
		for fd := uint32(0); fd < max; fd++ {
			arq, err := k.u64(vet + uint64(fd)*8)
			if err != nil {
				break // fim da parte da tabela que está na memória
			}
			arq &^= 3 // os bits de baixo guardam marcas em alguns kernels
			if !doKernel(arq) {
				continue
			}
			if fop, err := k.u64(arq + d.fop); err != nil || fop != ops {
				continue
			}
			s := Soquete{PID: p.PID, Processo: p.Nome, Descritor: int(fd)}
			if ino, err := k.u64(arq + d.inode); err == nil && doKernel(ino) {
				s.Inode, _ = k.u64(ino + d.ino)
			}
			sock, err := k.u64(arq + d.priv)
			if err != nil || !doKernel(sock) {
				continue
			}
			tipo, _ := k.u32(sock + d.tipo)
			sk, err := k.u64(sock + d.sk)
			if err != nil || !doKernel(sk) {
				ss = append(ss, s)
				continue
			}
			var b [16]byte
			_ = k.ler(k.pgd, sk+d.fam, b[:2])
			fam := binary.LittleEndian.Uint16(b[:2])
			proto := uint16(0)
			if eProto == nil && k.ler(k.pgd, sk+oProto, b[:2]) == nil {
				proto = binary.LittleEndian.Uint16(b[:2])
			}
			s.Familia, s.Tipo = nomeDaFamilia(fam), nomeDoTipo(fam, uint16(tipo), proto)
			if eRede == nil && temRede {
				if rede, err := k.u64(sk + oRede); err == nil && doKernel(rede) {
					s.RedeConhecida, s.RedePrincipal = true, rede == redeInicial
				}
			}
			if fam == 2 || fam == 10 {
				_ = k.ler(k.pgd, sk+d.num, b[:2])
				s.PortaLocal = int(binary.LittleEndian.Uint16(b[:2]))
				_ = k.ler(k.pgd, sk+d.dport, b[:2])
				s.PortaRem = int(binary.BigEndian.Uint16(b[:2]))
				if s.Tipo == "tcp" {
					_ = k.ler(k.pgd, sk+d.est, b[:1])
					s.Estado = estadosTCP[b[0]]
				}
				if fam == 2 || e6d != nil || e6s != nil {
					if k.ler(k.pgd, sk+d.saddr, b[:4]) == nil {
						s.Local = netip.AddrFrom4([4]byte(b[:4])).String()
					}
					if k.ler(k.pgd, sk+d.daddr, b[:4]) == nil {
						s.Remoto = netip.AddrFrom4([4]byte(b[:4])).String()
					}
				} else {
					if k.ler(k.pgd, sk+oV6s, b[:16]) == nil {
						s.Local = netip.AddrFrom16(b).Unmap().String()
					}
					if k.ler(k.pgd, sk+oV6d, b[:16]) == nil {
						s.Remoto = netip.AddrFrom16(b).Unmap().String()
					}
				}
				if s.PortaRem == 0 && (s.Remoto == "0.0.0.0" || s.Remoto == "::") {
					s.Remoto = ""
				}
			}
			ss = append(ss, s)
		}
	}
	return ss, nil
}

func nomeDaFamilia(f uint16) string {
	switch f {
	case 1:
		return "unix"
	case 2:
		return "inet"
	case 10:
		return "inet6"
	case 16:
		return "netlink"
	case 17:
		return "pacote"
	}
	return fmt.Sprintf("família %d", f)
}

func nomeDoTipo(fam, tipo, proto uint16) string {
	if fam == 2 || fam == 10 {
		switch {
		case tipo == 1 && (proto == 6 || proto == 0):
			return "tcp"
		case tipo == 2 && (proto == 17 || proto == 0):
			return "udp"
		case tipo == 3:
			return fmt.Sprintf("bruto (protocolo %d)", proto)
		}
	}
	switch tipo {
	case 1:
		return "fluxo"
	case 2:
		return "datagrama"
	case 3:
		return "bruto"
	case 5:
		return "pacotes em sequência"
	}
	return fmt.Sprintf("tipo %d", tipo)
}
