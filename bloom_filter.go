package main

import (
	"encoding/binary"
	"errors"
	"hash/fnv"
)

type BloomFilter struct {
	size      uint
	numHashes uint
	bits      []uint64
}

func NewBloomFilter(size, numHashes uint) (*BloomFilter, error) {
	if size == 0 {
		return nil, errors.New("filter size must be greater than zero")
	}
	if numHashes == 0 {
		return nil, errors.New("number of hashes must be greater than zero")
	}

	return &BloomFilter{
		size:      size,
		numHashes: numHashes,
		bits:      make([]uint64, (size+63)/64),
	}, nil
}

func (bf *BloomFilter) Add(value string) error {
	if bf == nil {
		return errors.New("bloom filter is nil")
	}
	if value == "" {
		return errors.New("password must not be empty")
	}

	for i := uint(0); i < bf.numHashes; i++ {
		bf.setBit(bf.hash(value, i))
	}

	return nil
}

func (bf *BloomFilter) Contains(value string) bool {
	if bf == nil || value == "" {
		return false
	}

	for i := uint(0); i < bf.numHashes; i++ {
		if !bf.getBit(bf.hash(value, i)) {
			return false
		}
	}

	return true
}

func CheckPasswordUniqueness(bf *BloomFilter, passwords []string) map[string]string {
	results := make(map[string]string, len(passwords))

	for _, password := range passwords {
		switch {
		case password == "":
			results[password] = "некоректне значення"
		case bf.Contains(password):
			results[password] = "вже використаний"
		default:
			results[password] = "унікальний"
			_ = bf.Add(password)
		}
	}

	return results
}

func (bf *BloomFilter) hash(value string, seed uint) uint {
	hasher := fnv.New64a()
	var seedBytes [8]byte
	binary.LittleEndian.PutUint64(seedBytes[:], uint64(seed))
	_, _ = hasher.Write(seedBytes[:])
	_, _ = hasher.Write([]byte(value))
	return uint(hasher.Sum64() % uint64(bf.size))
}

func (bf *BloomFilter) setBit(position uint) {
	bf.bits[position/64] |= 1 << (position % 64)
}

func (bf *BloomFilter) getBit(position uint) bool {
	return bf.bits[position/64]&(1<<(position%64)) != 0
}
