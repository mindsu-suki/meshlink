package proto

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"time"
)

const (
	ServiceBuiltinPing  = "__meshlink_ping"
	ServiceBuiltinSpeed = "__meshlink_speed"

	speedFramePing byte = 'P'
	speedFrameData byte = 'U'
	speedFrameEnd  byte = 'E'
	speedFrameRes  byte = 'R'
	speedFrameDown byte = 'D'
	speedFrameQuit byte = 'Q'

	maxSpeedFrameLen     = 256 * 1024
	speedChunkSize       = 16 * 1024
	speedRateBytesPerSec = 100 * 1000 * 1000 / 8
)

type SpeedTestUpdate struct {
	TestID       string  `json:"test_id"`
	SourceID     string  `json:"source_id"`
	TargetID     string  `json:"target_id"`
	Phase        string  `json:"phase"` // ping | upload | download | done | error
	Mode         string  `json:"mode,omitempty"`
	RTTMs        float64 `json:"rtt_ms,omitempty"`
	MinRTTMs     float64 `json:"min_rtt_ms,omitempty"`
	JitterMs     float64 `json:"jitter_ms,omitempty"`
	UploadMbps   float64 `json:"upload_mbps,omitempty"`
	DownloadMbps float64 `json:"download_mbps,omitempty"`
	CurrentMbps  float64 `json:"current_mbps,omitempty"`
	Progress     int     `json:"progress"`
	BytesSent    int64   `json:"bytes_sent,omitempty"`
	BytesRecv    int64   `json:"bytes_recv,omitempty"`
	Error        string  `json:"error,omitempty"`
	TS           int64   `json:"ts"`
}

type speedPacer struct {
	next time.Time
}

func (p *speedPacer) wait(ctx context.Context, bytes int) error {
	if bytes <= 0 {
		return nil
	}
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	if delay := time.Until(p.next); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	start := p.next
	if start.Before(now) {
		start = now
	}
	p.next = start.Add(time.Duration(float64(bytes) / float64(speedRateBytesPerSec) * float64(time.Second)))
	return nil
}

func writeSpeedFrame(w io.Writer, typ byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readSpeedFrame(r io.Reader, scratch []byte) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:5]))
	if n > maxSpeedFrameLen {
		return 0, nil, errors.New("speed frame too large")
	}
	if n == 0 {
		return hdr[0], nil, nil
	}
	var buf []byte
	if n <= len(scratch) {
		buf = scratch[:n]
	} else {
		buf = make([]byte, n)
	}
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return hdr[0], buf, nil
}

// ServePingStream echoes 8-byte ping payloads on a single lightweight RTT probe stream.
func ServePingStream(rwc io.ReadWriteCloser) {
	defer rwc.Close()
	var buf [8]byte
	for {
		if _, err := io.ReadFull(rwc, buf[:]); err != nil {
			return
		}
		if _, err := rwc.Write(buf[:]); err != nil {
			return
		}
	}
}

// MeasureStreamPing executes one 8-byte RTT probe on an opened __meshlink_ping stream.
func MeasureStreamPing(rwc io.ReadWriteCloser) (time.Duration, error) {
	defer rwc.Close()
	var req [8]byte
	binary.BigEndian.PutUint64(req[:], uint64(time.Now().UnixNano()))
	t0 := time.Now()
	if _, err := rwc.Write(req[:]); err != nil {
		return 0, err
	}
	var resp [8]byte
	if _, err := io.ReadFull(rwc, resp[:]); err != nil {
		return 0, err
	}
	return time.Since(t0), nil
}

// ServeSpeedStream handles responder side of a bidirectional speed & RTT test.
func ServeSpeedStream(rwc io.ReadWriteCloser) {
	defer rwc.Close()
	scratch := make([]byte, 64*1024)
	sendChunk := make([]byte, speedChunkSize)
	var downPacer speedPacer
	for i := range sendChunk {
		sendChunk[i] = byte(i * 31)
	}

	var ulStart time.Time
	var ulBytes uint64

	for {
		typ, payload, err := readSpeedFrame(rwc, scratch)
		if err != nil {
			return
		}
		switch typ {
		case speedFramePing:
			if err := writeSpeedFrame(rwc, speedFramePing, payload); err != nil {
				return
			}
		case speedFrameData:
			if ulStart.IsZero() {
				ulStart = time.Now()
			}
			ulBytes += uint64(len(payload))
		case speedFrameEnd:
			elapsed := time.Since(ulStart)
			if ulStart.IsZero() || elapsed <= 0 {
				elapsed = time.Millisecond
			}
			var res [16]byte
			binary.BigEndian.PutUint64(res[0:8], ulBytes)
			binary.BigEndian.PutUint64(res[8:16], uint64(elapsed.Nanoseconds()))
			ulStart = time.Time{}
			ulBytes = 0
			if err := writeSpeedFrame(rwc, speedFrameRes, res[:]); err != nil {
				return
			}
		case speedFrameDown:
			durMs := 3000
			if len(payload) >= 4 {
				durMs = int(binary.BigEndian.Uint32(payload[:4]))
			}
			if durMs < 500 {
				durMs = 500
			}
			if durMs > 10000 {
				durMs = 10000
			}
			deadline := time.Now().Add(time.Duration(durMs) * time.Millisecond)
			for time.Now().Before(deadline) {
				if err := downPacer.wait(context.Background(), len(sendChunk)+5); err != nil {
					return
				}
				if err := writeSpeedFrame(rwc, speedFrameData, sendChunk); err != nil {
					return
				}
			}
			if err := writeSpeedFrame(rwc, speedFrameEnd, nil); err != nil {
				return
			}
		case speedFrameQuit:
			return
		}
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// RunSpeedTestClient executes ping -> upload -> download on an already opened __meshlink_speed stream,
// emitting real-time SpeedTestUpdate samples via emit.
func RunSpeedTestClient(
	ctx context.Context,
	rwc io.ReadWriteCloser,
	testID, sourceID, targetID, mode string,
	phaseDuration time.Duration,
	emit func(SpeedTestUpdate),
) SpeedTestUpdate {
	defer rwc.Close()
	if phaseDuration < 500*time.Millisecond {
		phaseDuration = 500 * time.Millisecond
	}
	if phaseDuration > 10*time.Second {
		phaseDuration = 10 * time.Second
	}

	base := SpeedTestUpdate{
		TestID:   testID,
		SourceID: sourceID,
		TargetID: targetID,
		Mode:     mode,
	}
	fail := func(err error) SpeedTestUpdate {
		u := base
		u.Phase = "error"
		u.Error = err.Error()
		u.TS = time.Now().UnixMilli()
		emit(u)
		return u
	}

	scratch := make([]byte, 64*1024)
	sendChunk := make([]byte, speedChunkSize)
	var uploadPacer speedPacer
	for i := range sendChunk {
		sendChunk[i] = byte(i * 17)
	}

	// Phase 1: Latency & Jitter (6 probes)
	const pingRounds = 6
	var rtts []float64
	var minRTT float64
	for i := 0; i < pingRounds; i++ {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		var req [8]byte
		binary.BigEndian.PutUint64(req[:], uint64(i))
		t0 := time.Now()
		if err := writeSpeedFrame(rwc, speedFramePing, req[:]); err != nil {
			return fail(err)
		}
		typ, _, err := readSpeedFrame(rwc, scratch)
		if err != nil {
			return fail(err)
		}
		if typ != speedFramePing {
			return fail(errors.New("unexpected ping response frame"))
		}
		ms := float64(time.Since(t0).Microseconds()) / 1000.0
		rtts = append(rtts, ms)
		if i == 0 || ms < minRTT {
			minRTT = ms
		}
		avg, jitter := calcLatencyStats(rtts)
		base.RTTMs = round1(avg)
		base.MinRTTMs = round1(minRTT)
		base.JitterMs = round1(jitter)

		u := base
		u.Phase = "ping"
		u.Progress = int(float64(i+1) / float64(pingRounds) * 14.0)
		u.TS = time.Now().UnixMilli()
		emit(u)
		if i+1 < pingRounds {
			time.Sleep(45 * time.Millisecond)
		}
	}

	// Phase 2: Upload (source -> target)
	ulStart := time.Now()
	ulDeadline := ulStart.Add(phaseDuration)
	lastTick := ulStart
	var ulSent int64
	var winSent int64

	for time.Now().Before(ulDeadline) {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		if err := uploadPacer.wait(ctx, len(sendChunk)+5); err != nil {
			return fail(err)
		}
		if err := writeSpeedFrame(rwc, speedFrameData, sendChunk); err != nil {
			return fail(err)
		}
		ulSent += int64(len(sendChunk))
		winSent += int64(len(sendChunk))

		now := time.Now()
		if dt := now.Sub(lastTick); dt >= 250*time.Millisecond {
			instMbps := (float64(winSent) * 8.0) / (dt.Seconds() * 1e6)
			avgMbps := (float64(ulSent) * 8.0) / (now.Sub(ulStart).Seconds() * 1e6)
			pct := 14 + int(math.Min(1.0, now.Sub(ulStart).Seconds()/phaseDuration.Seconds())*43.0)
			u := base
			u.Phase = "upload"
			u.CurrentMbps = round2(instMbps)
			u.UploadMbps = round2(avgMbps)
			u.BytesSent = ulSent
			u.Progress = pct
			u.TS = now.UnixMilli()
			emit(u)
			lastTick = now
			winSent = 0
		}
	}

	if err := writeSpeedFrame(rwc, speedFrameEnd, nil); err != nil {
		return fail(err)
	}
	typ, resPayload, err := readSpeedFrame(rwc, scratch)
	if err != nil {
		return fail(err)
	}
	if typ != speedFrameRes || len(resPayload) < 16 {
		return fail(errors.New("unexpected upload summary frame"))
	}
	confirmedBytes := binary.BigEndian.Uint64(resPayload[0:8])
	confirmedNs := binary.BigEndian.Uint64(resPayload[8:16])
	ulSecs := float64(confirmedNs) / 1e9
	if ulSecs < 0.05 {
		ulSecs = time.Since(ulStart).Seconds()
	}
	if ulSecs <= 0 {
		ulSecs = 0.001
	}
	base.UploadMbps = round2((float64(confirmedBytes) * 8.0) / (ulSecs * 1e6))
	base.BytesSent = int64(confirmedBytes)

	uMid := base
	uMid.Phase = "upload"
	uMid.CurrentMbps = base.UploadMbps
	uMid.Progress = 57
	uMid.TS = time.Now().UnixMilli()
	emit(uMid)

	// Phase 3: Download (target -> source)
	var dReq [4]byte
	binary.BigEndian.PutUint32(dReq[:], uint32(phaseDuration.Milliseconds()))
	if err := writeSpeedFrame(rwc, speedFrameDown, dReq[:]); err != nil {
		return fail(err)
	}

	dlStart := time.Now()
	lastTick = dlStart
	var dlRecv int64
	var winRecv int64

	for {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		ftyp, payload, err := readSpeedFrame(rwc, scratch)
		if err != nil {
			return fail(err)
		}
		if ftyp == speedFrameEnd {
			break
		}
		if ftyp != speedFrameData {
			continue
		}
		if dlRecv == 0 {
			dlStart = time.Now()
			lastTick = dlStart
		}
		dlRecv += int64(len(payload))
		winRecv += int64(len(payload))

		now := time.Now()
		if dt := now.Sub(lastTick); dt >= 250*time.Millisecond {
			instMbps := (float64(winRecv) * 8.0) / (dt.Seconds() * 1e6)
			elapsed := now.Sub(dlStart).Seconds()
			if elapsed <= 0 {
				elapsed = 0.001
			}
			avgMbps := (float64(dlRecv) * 8.0) / (elapsed * 1e6)
			pct := 57 + int(math.Min(1.0, elapsed/phaseDuration.Seconds())*42.0)
			u := base
			u.Phase = "download"
			u.CurrentMbps = round2(instMbps)
			u.DownloadMbps = round2(avgMbps)
			u.BytesRecv = dlRecv
			u.Progress = pct
			u.TS = now.UnixMilli()
			emit(u)
			lastTick = now
			winRecv = 0
		}
	}

	dlSecs := time.Since(dlStart).Seconds()
	if dlSecs <= 0 {
		dlSecs = 0.001
	}
	base.DownloadMbps = round2((float64(dlRecv) * 8.0) / (dlSecs * 1e6))
	base.BytesRecv = dlRecv

	_ = writeSpeedFrame(rwc, speedFrameQuit, nil)

	done := base
	done.Phase = "done"
	done.CurrentMbps = base.DownloadMbps
	done.Progress = 100
	done.TS = time.Now().UnixMilli()
	emit(done)
	return done
}

func calcLatencyStats(samples []float64) (avg float64, jitter float64) {
	if len(samples) == 0 {
		return 0, 0
	}
	sum := 0.0
	for _, v := range samples {
		sum += v
	}
	avg = sum / float64(len(samples))
	if len(samples) > 1 {
		diffSum := 0.0
		for i := 1; i < len(samples); i++ {
			diffSum += math.Abs(samples[i] - samples[i-1])
		}
		jitter = diffSum / float64(len(samples)-1)
	}
	return avg, jitter
}
