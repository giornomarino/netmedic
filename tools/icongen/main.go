// Command icongen renders the NetMedic app icon (1024x1024 PNG) without external deps.
// Usage: go run ./tools/icongen build/appicon.png
package main

import (
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"sort"
)

const (
	N = 1024 // output size
	S = 4    // supersampling factor per axis
	M = N * S
)

type pt struct{ x, y float64 }
type mask []float64
type rgb [3]float64

func newMask() mask { return make(mask, N*N) }

func hex(h uint32) rgb {
	return rgb{float64(h>>16&0xff) / 255, float64(h>>8&0xff) / 255, float64(h&0xff) / 255}
}

func lerp(a, b rgb, t float64) rgb {
	t = clamp(t)
	return rgb{a[0] + (b[0]-a[0])*t, a[1] + (b[1]-a[1])*t, a[2] + (b[2]-a[2])*t}
}

func clamp(v float64) float64 { return math.Max(0, math.Min(1, v)) }

// rasterPoly fills a polygon (even-odd) with 4x4 supersampled anti-aliasing.
func rasterPoly(poly []pt) mask {
	m := newMask()
	inc := 1.0 / float64(S*S)
	xs := make([]float64, 0, 64)
	for sy := 0; sy < M; sy++ {
		y := (float64(sy) + 0.5) / S
		xs = xs[:0]
		for i := range poly {
			a, b := poly[i], poly[(i+1)%len(poly)]
			if (a.y <= y && b.y > y) || (b.y <= y && a.y > y) {
				xs = append(xs, a.x+(y-a.y)/(b.y-a.y)*(b.x-a.x))
			}
		}
		sort.Float64s(xs)
		row := (sy / S) * N
		for i := 0; i+1 < len(xs); i += 2 {
			s0 := int(math.Ceil(xs[i]*S - 0.5))
			s1 := int(math.Floor(xs[i+1]*S - 0.5))
			if s0 < 0 {
				s0 = 0
			}
			if s1 > M-1 {
				s1 = M - 1
			}
			for sx := s0; sx <= s1; sx++ {
				m[row+sx/S] += inc
			}
		}
	}
	return m
}

// rasterFunc samples an arbitrary inside-test within a bounding box.
func rasterFunc(x0, y0, x1, y1 int, inside func(x, y float64) bool) mask {
	m := newMask()
	inc := 1.0 / float64(S*S)
	for sy := y0 * S; sy < y1*S; sy++ {
		y := (float64(sy) + 0.5) / S
		row := (sy / S) * N
		for sx := x0 * S; sx < x1*S; sx++ {
			if inside((float64(sx)+0.5)/S, y) {
				m[row+sx/S] += inc
			}
		}
	}
	return m
}

func cubic(p0, p1, p2, p3 pt, steps int) []pt {
	out := make([]pt, 0, steps)
	for i := 1; i <= steps; i++ {
		t := float64(i) / float64(steps)
		mt := 1 - t
		a, b, c, d := mt*mt*mt, 3*mt*mt*t, 3*mt*t*t, t*t*t
		out = append(out, pt{a*p0.x + b*p1.x + c*p2.x + d*p3.x, a*p0.y + b*p1.y + c*p2.y + d*p3.y})
	}
	return out
}

func at(m mask, x, y int) float64 {
	if x < 0 || y < 0 || x >= N || y >= N {
		return 0
	}
	return m[y*N+x]
}

func shift(m mask, dx, dy int) mask {
	out := newMask()
	for y := 0; y < N; y++ {
		for x := 0; x < N; x++ {
			out[y*N+x] = at(m, x-dx, y-dy)
		}
	}
	return out
}

func blur(m mask, r int) mask {
	w := float64(2*r + 1)
	cur := m
	for pass := 0; pass < 3; pass++ {
		h := newMask()
		for y := 0; y < N; y++ {
			sum := 0.0
			for x := -r; x <= r; x++ {
				sum += at(cur, x, y)
			}
			for x := 0; x < N; x++ {
				h[y*N+x] = sum / w
				sum += at(cur, x+r+1, y) - at(cur, x-r, y)
			}
		}
		v := newMask()
		for x := 0; x < N; x++ {
			sum := 0.0
			for y := -r; y <= r; y++ {
				sum += at(h, x, y)
			}
			for y := 0; y < N; y++ {
				v[y*N+x] = sum / w
				sum += at(h, x, y+r+1) - at(h, x, y-r)
			}
		}
		cur = v
	}
	return cur
}

func segDist(px, py float64, a, b pt) float64 {
	dx, dy := b.x-a.x, b.y-a.y
	t := clamp(((px-a.x)*dx + (py-a.y)*dy) / (dx*dx + dy*dy))
	ex, ey := px-(a.x+t*dx), py-(a.y+t*dy)
	return math.Sqrt(ex*ex + ey*ey)
}

// canvas stores premultiplied RGBA.
type canvas struct{ r, g, b, a []float64 }

func (c *canvas) over(i int, col rgb, alpha float64) {
	alpha = clamp(alpha)
	if alpha == 0 {
		return
	}
	k := 1 - alpha
	c.r[i] = col[0]*alpha + c.r[i]*k
	c.g[i] = col[1]*alpha + c.g[i]*k
	c.b[i] = col[2]*alpha + c.b[i]*k
	c.a[i] = alpha + c.a[i]*k
}

func main() {
	outPath := "appicon.png"
	if len(os.Args) > 1 {
		outPath = os.Args[1]
	}

	// macOS icon grid: 824px body centred, continuous-corner superellipse.
	const half, cx, cy, n = 412.0, 512.0, 506.0, 5.0
	body := rasterFunc(90, 84, 934, 928, func(x, y float64) bool {
		dx, dy := math.Abs(x-cx)/half, math.Abs(y-cy)/half
		return math.Pow(dx, n)+math.Pow(dy, n) <= 1
	})

	// Shield silhouette.
	T, R, B := pt{512, 268}, pt{714, 332}, pt{512, 772}
	shieldPoly := []pt{T}
	shieldPoly = append(shieldPoly, cubic(T, pt{582, 312}, pt{652, 328}, R, 48)...)
	shieldPoly = append(shieldPoly, pt{714, 508})
	shieldPoly = append(shieldPoly, cubic(pt{714, 508}, pt{714, 640}, pt{628, 724}, B, 64)...)
	shieldPoly = append(shieldPoly, cubic(B, pt{396, 724}, pt{310, 640}, pt{310, 508}, 64)...)
	shieldPoly = append(shieldPoly, pt{310, 332})
	shieldPoly = append(shieldPoly, cubic(pt{310, 332}, pt{372, 328}, pt{442, 312}, T, 48)...)
	shield := rasterPoly(shieldPoly)

	// Heartbeat / signal pulse line.
	pulse := []pt{{372, 526}, {442, 526}, {476, 448}, {532, 616}, {572, 488}, {598, 526}, {652, 526}}
	const strokeR = 19.0
	stroke := rasterFunc(340, 410, 690, 650, func(x, y float64) bool {
		for i := 0; i+1 < len(pulse); i++ {
			if segDist(x, y, pulse[i], pulse[i+1]) <= strokeR {
				return true
			}
		}
		return false
	})

	bodyShadow := blur(shift(body, 0, 14), 16)
	shieldShadow := blur(shift(shield, 0, 22), 24)

	c := &canvas{make([]float64, N*N), make([]float64, N*N), make([]float64, N*N), make([]float64, N*N)}
	bgA, bgB := hex(0x5B8CFF), hex(0x3F2FC4)
	white := hex(0xFFFFFF)
	shieldTop, shieldBot := hex(0xFFFFFF), hex(0xDCE3FF)
	lineA, lineB := hex(0x4C7DFF), hex(0x5A35DA)
	shadowCol := hex(0x0B0B3A)

	for y := 0; y < N; y++ {
		for x := 0; x < N; x++ {
			i := y*N + x
			fx, fy := float64(x)+0.5, float64(y)+0.5

			// 1. Soft drop shadow under the icon body.
			c.over(i, hex(0x000000), bodyShadow[i]*0.30)

			// 2. Body gradient with a soft top-left sheen.
			if cov := math.Min(1, body[i]); cov > 0 {
				col := lerp(bgA, bgB, ((fx-100)+(fy-94))/(2*824))
				d := math.Hypot(fx-330, fy-110) / 760
				col = lerp(col, white, math.Pow(clamp(1-d), 2)*0.22)
				c.over(i, col, cov)

				// 3. Shield shadow, clipped to the body.
				c.over(i, shadowCol, shieldShadow[i]*0.42*cov)
			}

			// 4. Shield fill.
			if cov := math.Min(1, shield[i]); cov > 0 {
				c.over(i, lerp(shieldTop, shieldBot, (fy-268)/(772-268)), cov)
			}

			// 5. Pulse stroke.
			if cov := math.Min(1, stroke[i]); cov > 0 {
				c.over(i, lerp(lineA, lineB, (fx-372)/(652-372)), cov)
			}
		}
	}

	img := image.NewNRGBA(image.Rect(0, 0, N, N))
	for i := 0; i < N*N; i++ {
		a := c.a[i]
		if a <= 0 {
			continue
		}
		img.Pix[i*4+0] = uint8(clamp(c.r[i]/a)*255 + 0.5)
		img.Pix[i*4+1] = uint8(clamp(c.g[i]/a)*255 + 0.5)
		img.Pix[i*4+2] = uint8(clamp(c.b[i]/a)*255 + 0.5)
		img.Pix[i*4+3] = uint8(clamp(a)*255 + 0.5)
	}
	_ = color.NRGBA{}

	f, err := os.Create(outPath)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		panic(err)
	}
}
