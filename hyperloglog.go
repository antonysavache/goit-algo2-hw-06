package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"os"
	"regexp"
	"time"
)

var ipCandidatePattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

type HyperLogLog struct {
	precision uint8
	registers []uint8
}

type ComparisonResult struct {
	ExactCount   uint64
	ExactTime    time.Duration
	HLLCount     float64
	HLLTime      time.Duration
	HLLPrecision uint8
}

func NewHyperLogLog(precision uint8) (*HyperLogLog, error) {
	if precision < 4 || precision > 16 {
		return nil, errors.New("precision must be in range [4, 16]")
	}

	return &HyperLogLog{
		precision: precision,
		registers: make([]uint8, 1<<precision),
	}, nil
}

func (hll *HyperLogLog) Add(value string) {
	hash := hash64(value)
	index := hash >> (64 - hll.precision)
	remaining := (hash << hll.precision) | (1 << (hll.precision - 1))
	rank := uint8(bits.LeadingZeros64(remaining) + 1)

	if rank > hll.registers[index] {
		hll.registers[index] = rank
	}
}

func (hll *HyperLogLog) Count() float64 {
	m := float64(len(hll.registers))
	sum := 0.0
	zeroRegisters := 0

	for _, register := range hll.registers {
		sum += math.Pow(2, -float64(register))
		if register == 0 {
			zeroRegisters++
		}
	}

	estimate := alpha(len(hll.registers)) * m * m / sum
	if estimate <= 2.5*m && zeroRegisters > 0 {
		return m * math.Log(m/float64(zeroRegisters))
	}

	return estimate
}

func LoadIPAddresses(path string, handle func(string)) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	for scanner.Scan() {
		ip, ok := extractIP(scanner.Text())
		if !ok {
			continue
		}
		handle(ip)
	}

	return scanner.Err()
}

func CountUniqueExact(path string) (uint64, error) {
	unique := make(map[string]struct{})
	err := LoadIPAddresses(path, func(ip string) {
		unique[ip] = struct{}{}
	})
	if err != nil {
		return 0, err
	}

	return uint64(len(unique)), nil
}

func CountUniqueHyperLogLog(path string, precision uint8) (float64, error) {
	hll, err := NewHyperLogLog(precision)
	if err != nil {
		return 0, err
	}

	err = LoadIPAddresses(path, func(ip string) {
		hll.Add(ip)
	})
	if err != nil {
		return 0, err
	}

	return hll.Count(), nil
}

func CompareCountingMethods(path string, precision uint8) (ComparisonResult, error) {
	start := time.Now()
	exactCount, err := CountUniqueExact(path)
	if err != nil {
		return ComparisonResult{}, err
	}
	exactTime := time.Since(start)

	start = time.Now()
	hllCount, err := CountUniqueHyperLogLog(path, precision)
	if err != nil {
		return ComparisonResult{}, err
	}
	hllTime := time.Since(start)

	return ComparisonResult{
		ExactCount:   exactCount,
		ExactTime:    exactTime,
		HLLCount:     hllCount,
		HLLTime:      hllTime,
		HLLPrecision: precision,
	}, nil
}

func PrintComparisonTable(result ComparisonResult) {
	fmt.Println("Результати порівняння:")
	fmt.Printf("%-28s %18s %15s\n", "", "Точний підрахунок", "HyperLogLog")
	fmt.Printf("%-28s %18.1f %15.1f\n", "Унікальні елементи", float64(result.ExactCount), result.HLLCount)
	fmt.Printf("%-28s %18.6f %15.6f\n", "Час виконання (сек.)", result.ExactTime.Seconds(), result.HLLTime.Seconds())
}

func extractIP(line string) (string, bool) {
	candidates := ipCandidatePattern.FindAllString(line, -1)
	for _, candidate := range candidates {
		ip, err := netip.ParseAddr(candidate)
		if err == nil && ip.Is4() {
			return ip.String(), true
		}
	}

	return "", false
}

func hash64(value string) uint64 {
	sum := sha256.Sum256([]byte(value))
	return binary.BigEndian.Uint64(sum[:8])
}

func alpha(m int) float64 {
	switch m {
	case 16:
		return 0.673
	case 32:
		return 0.697
	case 64:
		return 0.709
	default:
		return 0.7213 / (1 + 1.079/float64(m))
	}
}
