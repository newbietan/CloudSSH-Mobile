package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/webrtc/v4"
)

func signal(conn net.Conn, p *webrtc.PeerConnection) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	var size uint32
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil || size == 0 || size > 12288 {
		return fmt.Errorf("invalid native offer size: %v", err)
	}
	offer := make([]byte, size)
	if _, err := io.ReadFull(conn, offer); err != nil {
		return err
	}
	if err := p.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: string(offer)}); err != nil {
		return err
	}
	answer, err := p.CreateAnswer(nil)
	if err != nil {
		return err
	}
	gathered := webrtc.GatheringCompletePromise(p)
	if err := p.SetLocalDescription(answer); err != nil {
		return err
	}
	select {
	case <-gathered:
	case <-time.After(8 * time.Second):
		return fmt.Errorf("local ICE gathering timed out")
	}
	sdp := p.LocalDescription().SDP
	if err := binary.Write(conn, binary.BigEndian, uint32(len(sdp))); err != nil {
		return err
	}
	_, err = io.WriteString(conn, sdp)
	return err
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("invalid fixture arguments")
	}
	reject := os.Args[2] == "reject"
	settings := webrtc.SettingEngine{}
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	peer, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings)).NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		log.Fatal(err)
	}
	defer peer.Close()
	finished := make(chan error, 1)
	result := func(err error) {
		select {
		case finished <- err:
		default:
		}
	}
	peer.OnDataChannel(func(channel *webrtc.DataChannel) {
		if reject || channel.Label() != "cloudssh-rdp-peer-v2" || !channel.Ordered() ||
			channel.MaxRetransmits() != nil || channel.MaxPacketLifeTime() != nil {
			result(fmt.Errorf("unexpected channel or reliability"))
			return
		}
		channel.OnOpen(func() {
			pair, err := peer.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
			if err != nil || pair == nil || pair.Local.Typ != webrtc.ICECandidateTypeHost || pair.Remote.Typ != webrtc.ICECandidateTypeHost {
				result(fmt.Errorf("fixture did not select a direct local pair: %v", err))
				return
			}
			if err := channel.SendText(`{"type":"direct_ready","local":"host","remote":"host"}`); err != nil {
				result(err)
			}
		})
		frames := 0
		channel.OnMessage(func(message webrtc.DataChannelMessage) {
			if message.IsString {
				if frames != 128 || string(message.Data) != `{"type":"ping","id":1}` {
					result(fmt.Errorf("invalid ping after %d frames", frames))
					return
				}
				result(channel.SendText(`{"type":"pong","id":1}`))
				return
			}
			if len(message.Data) != 16384 {
				result(fmt.Errorf("invalid frame length: %d", len(message.Data)))
				return
			}
			for offset, value := range message.Data {
				if value != byte((offset+frames)%251) {
					result(fmt.Errorf("invalid frame order or content"))
					return
				}
			}
			frames++
			if err := channel.Send(message.Data); err != nil {
				result(err)
			}
		})
		channel.OnClose(func() { result(fmt.Errorf("channel closed before the round trip finished")) })
	})
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(30 * time.Second))
	if err := os.WriteFile(os.Args[1], []byte(strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)), 0600); err != nil {
		log.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		log.Fatal(err)
	}
	if err := signal(conn, peer); err != nil {
		log.Fatal(err)
	}
	deadline := 20 * time.Second
	if reject {
		deadline = 8 * time.Second
	}
	select {
	case err := <-finished:
		if err != nil {
			log.Fatal(err)
		}
		// The peer closes after reading the final pong.
		<-time.After(time.Second)
	case <-time.After(deadline):
		if !reject {
			log.Fatal("no round trip")
		}
	}
}
