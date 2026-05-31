import os
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext


MAX_OUTPUT_VALUES = 300
CHUNK_SIZE = 1024 * 1024


def format_number_list(values, total_count=None, limit: int = MAX_OUTPUT_VALUES) -> str:
    values_count = len(values) if total_count is None else total_count
    shown_values = list(values[:limit])

    if values_count <= limit:
        return str(shown_values)

    hidden_count = values_count - limit
    return f"{shown_values}\n... показаны первые {limit} из {values_count}, скрыто: {hidden_count}"


def is_prime(n: int) -> bool:
    """Проверка числа на простоту."""
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False

    i = 3
    while i * i <= n:
        if n % i == 0:
            return False
        i += 2

    return True


def gcd(a: int, b: int) -> int:
    """Обычный алгоритм Евклида."""
    while b != 0:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int):
    """
    Расширенный алгоритм Евклида.
    Возвращает d, x, y:
    a * x + b * y = d
    """
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y

    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """
    Нахождение обратного элемента:
    a^(-1) mod m.
    В программе используется для вычисления KO:
    KO * KC ≡ 1 mod φ(r)
    """
    d, x, _ = extended_gcd(a, m)

    if d != 1:
        raise ValueError("Обратного элемента не существует, так как НОД(KC, φ(r)) ≠ 1.")

    return x % m


def fast_pow_mod(base: int, exponent: int, modulus: int) -> int:
    """
    Быстрое возведение в степень по модулю.
    Вычисляет base^exponent mod modulus.
    """
    result = 1
    base = base % modulus

    while exponent > 0:
        if exponent & 1:
            result = (result * base) % modulus

        base = (base * base) % modulus
        exponent >>= 1

    return result


def encrypt_bytes(data: bytes, ko: int, r: int):
    encrypted_blocks = []
    encrypted_byte_stream = bytearray()
    encrypted_block_by_byte = [fast_pow_mod(byte_value, ko, r) for byte_value in range(256)]

    for byte_value in data:
        block = encrypted_block_by_byte[byte_value]
        encrypted_blocks.append(block)
        encrypted_byte_stream.extend(block.to_bytes(2, byteorder="big"))

    return encrypted_blocks, encrypted_byte_stream


def decrypt_bytes(encrypted_data: bytes, kc: int, r: int):
    if len(encrypted_data) % 2 != 0:
        raise ValueError("Размер зашифрованного файла должен быть кратен 2 байтам.")

    encrypted_blocks = []
    decrypted_bytes = bytearray()

    for i in range(0, len(encrypted_data), 2):
        block = int.from_bytes(encrypted_data[i:i + 2], byteorder="big")
        encrypted_blocks.append(block)

        if block >= r:
            raise ValueError(
                f"Зашифрованный блок {block} не может быть больше или равен r = {r}."
            )

        decrypted_value = fast_pow_mod(block, kc, r)

        if decrypted_value > 255:
            raise ValueError(
                f"После расшифрования получено значение вне диапазона байта: {decrypted_value}."
            )

        decrypted_bytes.append(decrypted_value)

    return encrypted_blocks, decrypted_bytes


def encrypt_file_stream(input_filename: str, output_filename: str, ko: int, r: int):
    encrypted_block_by_byte = [fast_pow_mod(byte_value, ko, r) for byte_value in range(256)]
    high_byte_table = bytes(block >> 8 for block in encrypted_block_by_byte)
    low_byte_table = bytes(block & 0xFF for block in encrypted_block_by_byte)
    source_byte_count = 0
    encrypted_block_count = 0
    encrypted_byte_count = 0
    encrypted_block_sample = []
    encrypted_byte_sample = []

    with open(input_filename, "rb") as input_file, open(output_filename, "wb") as output_file:
        while True:
            chunk = input_file.read(CHUNK_SIZE)
            if not chunk:
                break

            source_byte_count += len(chunk)
            encrypted_chunk = bytearray(len(chunk) * 2)
            encrypted_high_bytes = chunk.translate(high_byte_table)
            encrypted_low_bytes = chunk.translate(low_byte_table)
            encrypted_chunk[0::2] = encrypted_high_bytes
            encrypted_chunk[1::2] = encrypted_low_bytes

            if len(encrypted_block_sample) < MAX_OUTPUT_VALUES:
                need = MAX_OUTPUT_VALUES - len(encrypted_block_sample)
                encrypted_block_sample.extend(
                    encrypted_block_by_byte[byte_value] for byte_value in chunk[:need]
                )

            if len(encrypted_byte_sample) < MAX_OUTPUT_VALUES:
                need = MAX_OUTPUT_VALUES - len(encrypted_byte_sample)
                encrypted_byte_sample.extend(encrypted_chunk[:need])

            output_file.write(encrypted_chunk)
            encrypted_block_count += len(chunk)
            encrypted_byte_count += len(encrypted_chunk)

    return {
        "source_byte_count": source_byte_count,
        "encrypted_block_count": encrypted_block_count,
        "encrypted_byte_count": encrypted_byte_count,
        "encrypted_block_sample": encrypted_block_sample,
        "encrypted_byte_sample": encrypted_byte_sample,
    }


def decrypt_file_stream(input_filename: str, output_filename: str, kc: int, r: int):
    if os.path.getsize(input_filename) % 2 != 0:
        raise ValueError("Размер зашифрованного файла должен быть кратен 2 байтам.")

    decrypted_value_by_block = [-1] * r
    for block in range(r):
        decrypted_value = fast_pow_mod(block, kc, r)
        if decrypted_value <= 255:
            decrypted_value_by_block[block] = decrypted_value

    encrypted_block_count = 0
    decrypted_byte_count = 0
    encrypted_block_sample = []
    decrypted_byte_sample = []

    with open(input_filename, "rb") as input_file, open(output_filename, "wb") as output_file:
        while True:
            chunk = input_file.read(CHUNK_SIZE)
            if not chunk:
                break

            decrypted_chunk = bytearray(len(chunk) // 2)

            for index in range(0, len(chunk), 2):
                block = (chunk[index] << 8) | chunk[index + 1]

                if block >= r:
                    raise ValueError(
                        f"Зашифрованный блок {block} не может быть больше или равен r = {r}."
                    )

                decrypted_value = decrypted_value_by_block[block]
                if decrypted_value < 0:
                    raise ValueError(
                        f"После расшифрования блока {block} получено значение вне диапазона байта."
                    )

                output_index = index // 2
                decrypted_chunk[output_index] = decrypted_value

                if len(encrypted_block_sample) < MAX_OUTPUT_VALUES:
                    encrypted_block_sample.append(block)

                if len(decrypted_byte_sample) < MAX_OUTPUT_VALUES:
                    decrypted_byte_sample.append(decrypted_value)

            output_file.write(decrypted_chunk)
            encrypted_block_count += len(decrypted_chunk)
            decrypted_byte_count += len(decrypted_chunk)

    return {
        "encrypted_block_count": encrypted_block_count,
        "decrypted_byte_count": decrypted_byte_count,
        "encrypted_block_sample": encrypted_block_sample,
        "decrypted_byte_sample": decrypted_byte_sample,
    }


def check_encrypt_parameters(p: int, q: int, kc: int):
    """
    Проверка параметров RSA для шифрования.
    """
    if not is_prime(p):
        raise ValueError("p должно быть простым числом.")

    if not is_prime(q):
        raise ValueError("q должно быть простым числом.")

    if p == q:
        raise ValueError("p и q не должны совпадать.")

    r = p * q
    phi = (p - 1) * (q - 1)

    if r <= 255:
        raise ValueError(
            "Модуль r = p * q должен быть больше 255, "
            "так как шифруются 8-битные значения от 0 до 255."
        )

    if r > 65535:
        raise ValueError(
            "Модуль r = p * q должен быть не больше 65535, "
            "так как каждый зашифрованный блок сохраняется как 16-битное число."
        )

    if kc <= 1 or kc >= phi:
        raise ValueError("KC должен быть больше 1 и меньше φ(r).")

    if gcd(kc, phi) != 1:
        raise ValueError("KC и φ(r) должны быть взаимно простыми.")

    ko = mod_inverse(kc, phi)

    return r, phi, ko


def check_decrypt_parameters(r: int, kc: int):
    """
    Проверка параметров для расшифрования.
    """
    if r <= 255:
        raise ValueError("Модуль r должен быть больше 255.")

    if r > 65535:
        raise ValueError("Модуль r должен быть не больше 65535.")

    if kc <= 1:
        raise ValueError("KC должен быть больше 1.")


class RSAFileApp:
    def __init__(self, root):
        self.root = root
        self.root.title("RSA: шифрование и расшифрование файлов")
        self.root.geometry("980x720")
        self.root.minsize(900, 650)

        self.input_encrypt_file = ""
        self.input_decrypt_file = ""

        self.create_widgets()

    def create_widgets(self):
        main = tk.Frame(self.root, padx=14, pady=14)
        main.pack(fill=tk.BOTH, expand=True)

        title = tk.Label(
            main,
            text="RSA: вычисление открытого ключа, шифрование и расшифрование файла",
            font=("Arial", 16, "bold")
        )
        title.pack(anchor="w", pady=(0, 12))

        info = tk.Label(
            main,
            text=(
                "Программа шифрует произвольный файл побайтно. "
                "Каждый зашифрованный байт сохраняется как 16-битный блок."
            ),
            font=("Arial", 10)
        )
        info.pack(anchor="w", pady=(0, 10))

        sections = tk.Frame(main)
        sections.pack(fill=tk.X)

        encrypt_frame = tk.LabelFrame(sections, text="Шифрование", padx=12, pady=12)
        encrypt_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 8))

        decrypt_frame = tk.LabelFrame(sections, text="Расшифрование", padx=12, pady=12)
        decrypt_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(8, 0))

        self.create_encrypt_section(encrypt_frame)
        self.create_decrypt_section(decrypt_frame)

        output_frame = tk.LabelFrame(main, text="Вывод программы", padx=8, pady=8)
        output_frame.pack(fill=tk.BOTH, expand=True, pady=(14, 0))

        self.output = scrolledtext.ScrolledText(output_frame, height=18, font=("Consolas", 10))
        self.output.pack(fill=tk.BOTH, expand=True)

        bottom_buttons = tk.Frame(main)
        bottom_buttons.pack(fill=tk.X, pady=(10, 0))

        clear_button = tk.Button(
            bottom_buttons,
            text="Очистить вывод",
            command=self.clear_output,
            height=2
        )
        clear_button.pack(side=tk.LEFT)

        example_button = tk.Button(
            bottom_buttons,
            text="Подставить пример p=37, q=11, KC=7",
            command=self.fill_example,
            height=2
        )
        example_button.pack(side=tk.LEFT, padx=8)

    def create_encrypt_section(self, parent):
        tk.Label(parent, text="p:").grid(row=0, column=0, sticky="w", pady=4)
        self.p_fixed_value = 37
        self.p_label = tk.Label(
            parent,
            text="37",
            width=18,
            anchor="w",
            relief=tk.SUNKEN,
            bg="#f0f0f0"
        )
        self.p_label.grid(row=0, column=1, sticky="we", pady=4)

        tk.Label(parent, text="q:").grid(row=1, column=0, sticky="w", pady=4)
        self.q_entry = tk.Entry(parent, width=18)
        self.q_entry.grid(row=1, column=1, sticky="we", pady=4)

        tk.Label(parent, text="KC:").grid(row=2, column=0, sticky="w", pady=4)
        self.kc_encrypt_entry = tk.Entry(parent, width=18)
        self.kc_encrypt_entry.grid(row=2, column=1, sticky="we", pady=4)

        calc_button = tk.Button(parent, text="Рассчитать KO", command=self.calculate_public_key)
        calc_button.grid(row=3, column=0, columnspan=2, sticky="we", pady=(8, 4))

        self.encrypt_info_label = tk.Label(parent, text="r, φ(r), KO пока не рассчитаны", justify=tk.LEFT)
        self.encrypt_info_label.grid(row=4, column=0, columnspan=2, sticky="w", pady=4)

        file_button = tk.Button(parent, text="Выбрать входной файл", command=self.choose_encrypt_file)
        file_button.grid(row=5, column=0, columnspan=2, sticky="we", pady=(12, 4))

        self.encrypt_file_label = tk.Label(parent, text="Файл не выбран", wraplength=390, justify=tk.LEFT)
        self.encrypt_file_label.grid(row=6, column=0, columnspan=2, sticky="w", pady=4)

        encrypt_button = tk.Button(
            parent,
            text="Зашифровать файл",
            command=self.encrypt_file,
            height=2,
            bg="#e8e8e8"
        )
        encrypt_button.grid(row=7, column=0, columnspan=2, sticky="we", pady=(12, 4))

        parent.columnconfigure(1, weight=1)

    def create_decrypt_section(self, parent):
        tk.Label(parent, text="r:").grid(row=0, column=0, sticky="w", pady=4)
        self.r_decrypt_entry = tk.Entry(parent, width=18)
        self.r_decrypt_entry.grid(row=0, column=1, sticky="we", pady=4)

        tk.Label(parent, text="KC:").grid(row=1, column=0, sticky="w", pady=4)
        self.kc_decrypt_entry = tk.Entry(parent, width=18)
        self.kc_decrypt_entry.grid(row=1, column=1, sticky="we", pady=4)

        file_button = tk.Button(parent, text="Выбрать зашифрованный файл", command=self.choose_decrypt_file)
        file_button.grid(row=2, column=0, columnspan=2, sticky="we", pady=(12, 4))

        self.decrypt_file_label = tk.Label(parent, text="Файл не выбран", wraplength=390, justify=tk.LEFT)
        self.decrypt_file_label.grid(row=3, column=0, columnspan=2, sticky="w", pady=4)

        decrypt_button = tk.Button(
            parent,
            text="Расшифровать файл",
            command=self.decrypt_file,
            height=2,
            bg="#e8e8e8"
        )
        decrypt_button.grid(row=4, column=0, columnspan=2, sticky="we", pady=(12, 4))

        hint = tk.Label(
            parent,
            text=(
                "Для расшифрования вводятся только r и KC.\n"
                "KO здесь не нужен, потому что расшифрование выполняется закрытым ключом."
            ),
            justify=tk.LEFT,
            wraplength=390
        )
        hint.grid(row=5, column=0, columnspan=2, sticky="w", pady=(12, 4))

        parent.columnconfigure(1, weight=1)

    def log(self, text: str):
        self.output.insert(tk.END, text + "\n")
        self.output.see(tk.END)

    def clear_output(self):
        self.output.delete("1.0", tk.END)

    def fill_example(self):
        self.set_entry_value(self.q_entry, "11")
        self.set_entry_value(self.kc_encrypt_entry, "7")
        self.set_entry_value(self.r_decrypt_entry, "407")
        self.set_entry_value(self.kc_decrypt_entry, "7")

        self.calculate_public_key()

    def set_entry_value(self, entry, value: str):
        entry.delete(0, tk.END)
        entry.insert(0, value)

    def get_int_from_entry(self, entry, name: str) -> int:
        value = entry.get().strip()
        if value == "":
            raise ValueError(f"Поле {name} не заполнено.")

        try:
            return int(value)
        except ValueError:
            raise ValueError(f"Поле {name} должно содержать целое число.")

    def calculate_public_key(self):
        try:
            p = self.p_fixed_value
            q = self.get_int_from_entry(self.q_entry, "q")
            kc = self.get_int_from_entry(self.kc_encrypt_entry, "KC")

            r, phi, ko = check_encrypt_parameters(p, q, kc)

            self.encrypt_info_label.config(
                text=f"r = {r}\nφ(r) = {phi}\nKO = {ko}"
            )

            self.log("=== Расчёт открытого ключа ===")
            self.log(f"p = {p}")
            self.log(f"q = {q}")
            self.log(f"r = p * q = {r}")
            self.log(f"φ(r) = (p - 1) * (q - 1) = {phi}")
            self.log(f"KC = {kc}")
            self.log(f"KO = {ko}")
            self.log(f"Проверка: (KC * KO) mod φ(r) = {(kc * ko) % phi}")
            self.log("")

            return r, phi, ko

        except ValueError as error:
            messagebox.showerror("Ошибка параметров", str(error))
            return None

    def choose_encrypt_file(self):
        filename = filedialog.askopenfilename(title="Выберите файл для шифрования")
        if filename:
            self.input_encrypt_file = filename
            self.encrypt_file_label.config(text=filename)

    def choose_decrypt_file(self):
        filename = filedialog.askopenfilename(title="Выберите файл для расшифрования")
        if filename:
            self.input_decrypt_file = filename
            self.decrypt_file_label.config(text=filename)

    def encrypt_file(self):
        result = self.calculate_public_key()

        if result is None:
            return

        if not self.input_encrypt_file:
            messagebox.showerror("Ошибка", "Сначала выберите входной файл.")
            return

        r, _, ko = result

        output_filename = filedialog.asksaveasfilename(
            title="Сохранить зашифрованный файл",
            defaultextension=".enc",
            filetypes=[
                ("Encrypted file", "*.enc"),
                ("Binary file", "*.bin"),
                ("All files", "*.*")
            ]
        )

        if not output_filename:
            return

        try:
            self.log("=== Шифрование файла ===")
            self.log("Идет обработка файла. Для больших видео это может занять некоторое время...")
            self.root.update_idletasks()

            result_info = encrypt_file_stream(self.input_encrypt_file, output_filename, ko, r)

            self.log(f"Исходный файл: {self.input_encrypt_file}")
            self.log(f"Зашифрованный файл: {output_filename}")
            self.log(f"Количество исходных байтов: {result_info['source_byte_count']}")
            self.log(f"Количество 16-битных зашифрованных блоков: {result_info['encrypted_block_count']}")
            self.log("")
            self.log("Зашифрованные 16-битные блоки в десятичной системе:")
            self.log(format_number_list(
                result_info["encrypted_block_sample"],
                result_info["encrypted_block_count"]
            ))
            self.log("")
            self.log("Содержимое зашифрованного файла как поток байтов в десятичной системе:")
            self.log(format_number_list(
                result_info["encrypted_byte_sample"],
                result_info["encrypted_byte_count"]
            ))
            self.log("")

            messagebox.showinfo("Готово", "Файл успешно зашифрован.")

        except Exception as error:
            messagebox.showerror("Ошибка шифрования", str(error))

    def decrypt_file(self):
        try:
            r = self.get_int_from_entry(self.r_decrypt_entry, "r")
            kc = self.get_int_from_entry(self.kc_decrypt_entry, "KC")

            check_decrypt_parameters(r, kc)

            if not self.input_decrypt_file:
                messagebox.showerror("Ошибка", "Сначала выберите зашифрованный файл.")
                return

            output_filename = filedialog.asksaveasfilename(
                title="Сохранить расшифрованный файл",
                defaultextension=".dec",
                filetypes=[
                    ("All files", "*.*")
                ]
            )

            if not output_filename:
                return

            self.log("=== Расшифрование файла ===")
            self.log("Идет обработка файла. Для больших видео это может занять некоторое время...")
            self.root.update_idletasks()

            result_info = decrypt_file_stream(self.input_decrypt_file, output_filename, kc, r)

            self.log(f"Зашифрованный файл: {self.input_decrypt_file}")
            self.log(f"Расшифрованный файл: {output_filename}")
            self.log(f"Количество зашифрованных 16-битных блоков: {result_info['encrypted_block_count']}")
            self.log("")
            self.log("Прочитанные зашифрованные 16-битные блоки:")
            self.log(format_number_list(
                result_info["encrypted_block_sample"],
                result_info["encrypted_block_count"]
            ))
            self.log("")
            self.log("Расшифрованные байты в десятичной системе:")
            self.log(format_number_list(
                result_info["decrypted_byte_sample"],
                result_info["decrypted_byte_count"]
            ))
            self.log("")

            messagebox.showinfo("Готово", "Файл успешно расшифрован.")

        except Exception as error:
            messagebox.showerror("Ошибка расшифрования", str(error))


def main():
    root = tk.Tk()
    app = RSAFileApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
