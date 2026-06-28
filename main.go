package main

import (
	"errors"
	"fmt"
	"os"
)

const defaultLogPath = "lms-stage-access.log"

func main() {
	runBloomFilterDemo()
	fmt.Println()
	runHyperLogLogDemo(defaultLogPath)
}

func runBloomFilterDemo() {
	bloom, err := NewBloomFilter(1000, 3)
	if err != nil {
		fmt.Println("Помилка ініціалізації фільтра Блума:", err)
		return
	}

	existingPasswords := []string{"password123", "admin123", "qwerty123"}
	for _, password := range existingPasswords {
		if err := bloom.Add(password); err != nil {
			fmt.Printf("Пароль '%s' не додано: %v\n", password, err)
		}
	}

	newPasswordsToCheck := []string{"password123", "newpassword", "admin123", "guest"}
	results := CheckPasswordUniqueness(bloom, newPasswordsToCheck)

	for _, password := range newPasswordsToCheck {
		fmt.Printf("Пароль '%s' - %s.\n", password, results[password])
	}
}

func runHyperLogLogDemo(path string) {
	result, err := CompareCountingMethods(path, 14)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Printf("Файл %s не знайдено. Додайте лог-файл у корінь проєкту для запуску завдання 2.\n", path)
			return
		}

		fmt.Println("Помилка обробки лог-файлу:", err)
		return
	}

	PrintComparisonTable(result)
}
