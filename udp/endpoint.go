package udp

import (
	"net"
	"net/netip"
	"slices"
	"sync/atomic"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

type endpoint struct {
	transport *Transport
	address   M.Socksaddr
	reserved  [3]byte
	batch     packetBatch
	known     atomic.Pointer[source]
}

type source struct {
	binding  *binding
	socket   *Socket
	address  M.Socksaddr
	local    packetInfo
	reserved [3]byte
}

func (s *source) Identity() []byte {
	identity, _ := netip.AddrPortFrom(s.address.Addr.WithZone(""), s.address.Port).MarshalBinary()
	return identity
}

func (s *source) Reply(packet *buf.Buffer) error {
	copy(packet.Bytes()[1:4], s.reserved[:])
	size := packet.Len()
	err := s.socket.batch.write(s.socket, []*buf.Buffer{packet}, s.address, s.local)
	if err == nil && s.binding.options.OnActivity != nil {
		s.binding.options.OnActivity(false, size, int64(size))
	}
	return err
}

func (e *endpoint) Authenticated(remote wireguard.Source) {
	s := remote.(*source)
	previous := e.known.Swap(s)
	if previous == s {
		return
	}
	if previous == nil {
		if e.address != s.address {
			e.transport.options.Logger.Trace("learned WireGuard peer endpoint ", s.address)
		}
	} else if previous.address != s.address {
		e.transport.options.Logger.Trace("WireGuard peer endpoint changed from ", previous.address, " to ", s.address)
	}
}

func (e *endpoint) Send(destination wireguard.Source, packets []*buf.Buffer) error {
	b := e.transport.current.Load()
	if b == nil {
		buf.ReleaseMulti(packets)
		return net.ErrClosed
	}
	if e.reserved != [3]byte{} {
		for _, packet := range packets {
			copy(packet.Bytes()[1:4], e.reserved[:])
		}
	}
	return b.sendTo(&e.batch, packets, destination.(*source))
}

func (e *endpoint) SendInitiation(packet *buf.Buffer, discover bool) error {
	b := e.transport.current.Load()
	if b == nil {
		packet.Release()
		return net.ErrClosed
	}
	if e.reserved != [3]byte{} {
		copy(packet.Bytes()[1:4], e.reserved[:])
	}
	known := e.known.Load()
	if known != nil && !discover {
		err := b.sendTo(&e.batch, []*buf.Buffer{packet.ToOwned()}, known)
		if err == nil || !e.address.IsValid() {
			packet.Release()
			return err
		}
		known = nil
	}
	var destinations []M.Socksaddr
	var lookupErr error
	if e.address.IsDomain() {
		var addresses []netip.Addr
		addresses, lookupErr = e.transport.options.Lookup(b.ctx, e.address.Fqdn)
		if lookupErr == nil {
			destinations = common.Map(addresses, func(address netip.Addr) M.Socksaddr {
				return M.SocksaddrFrom(address.Unmap(), e.address.Port)
			})
		}
	} else if e.address.IsValid() {
		destinations = []M.Socksaddr{e.address}
	}
	if known != nil && !slices.Contains(destinations, known.address) {
		destinations = append(destinations, known.address)
	}
	if len(destinations) == 0 {
		packet.Release()
		if lookupErr != nil {
			return E.Cause(lookupErr, "resolve peer ", e.address.Fqdn)
		}
		if e.address.IsDomain() {
			return E.New("no address for peer ", e.address.Fqdn)
		}
		return E.New("no WireGuard endpoint")
	}
	var sent bool
	var err error
	for _, destination := range destinations[:len(destinations)-1] {
		err = b.send(&e.batch, []*buf.Buffer{packet.ToOwned()}, destination, packetInfo{})
		sent = sent || err == nil
	}
	err = b.send(&e.batch, []*buf.Buffer{packet}, destinations[len(destinations)-1], packetInfo{})
	if sent {
		return nil
	}
	return err
}
