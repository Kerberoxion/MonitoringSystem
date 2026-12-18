# MonitoringSystem

Система мониторинга входящего сетевого трафика на Linux с использованием eBPF, XDP, AF_XDP и Java Foreign Function & Memory API.

XDP-программа классифицирует Ethernet-кадры, ведёт счётчики и отправляет события об аномалиях. Java-приложение получает перенаправленные кадры из AF_XDP, читает eBPF-карты и вычисляет задержки прохождения от XDP до пользовательского обработчика.

## Структура проекта

```text
MonitoringSystem/
├── ebpf/
│   └── xsk_logger.c         # XDP-программа и eBPF-карты
├── src/
│   ├── app/                 # Точка входа PacketLoggerApp
│   ├── bpf/                 # Чтение карт и RingBuf
│   ├── linux/               # Вызовы Linux API через FFM
│   ├── metrics/             # Измерение и вывод задержек
│   └── xsk/                 # Приём кадров через AF_XDP
├── legacy/                  # Предыдущая однофайловая реализация Java
├── build.sh                 # Сборка Java и eBPF
└── run.sh                   # Загрузка XDP и запуск приложения
```

## Требования

- Linux x86_64 с размером страницы 4096 байт, ядро с поддержкой XDP, AF_XDP, BPF RingBuf (Linux 5.8 и новее, рекомендуется ядро 6.x).
- JDK 22 или новее (проект также совместим с JDK 26).
- Clang/LLVM с поддержкой `-target bpf`, заголовки Linux UAPI и libbpf.
- `bpftool`, `iproute2`, `jq`, `util-linux` и `bash` для запуска.
- Права root на загрузку XDP-программы и создание сокета AF_XDP.

Для Debian/Ubuntu основные Linux-зависимости можно установить командой:

```bash
sudo apt update
sudo apt install clang llvm libbpf-dev linux-libc-dev iproute2 jq util-linux
```

Установите также JDK 22+ и `bpftool` из репозитория вашего дистрибутива. В Debian `bpftool` доступен как отдельный пакет. В Ubuntu он может поставляться с `linux-tools-common` и `linux-tools-$(uname -r)`.

## Сборка

Из корня клонированного репозитория выполните:

```bash
bash build.sh
```

Скрипт использует `JAVA_HOME`, если он задан, либо `javac` и `jar` из `PATH`. В результате появятся:

- `build/monitoring-system.jar` — исполняемый JAR с точкой входа `app.PacketLoggerApp`;
- `build/xsk_logger.o` — eBPF-объект ELF.

Внешние Java-зависимости отсутствуют. Каталог `build/` исключён из Git.

## Запуск

Выберите сетевой интерфейс:

```bash
ip -br link
```

Если файловая система BPF ещё не смонтирована, выполните:

```bash
sudo mount -t bpf bpf /sys/fs/bpf
```

Запустите систему, заменив `enp0s3` на имя нужного интерфейса:

```bash
sudo bash run.sh enp0s3
```

При необходимости можно явно указать режим XDP:

```bash
sudo bash run.sh enp0s3 xdpdrv      # native XDP
sudo bash run.sh enp0s3 xdpgeneric  # generic XDP
```

Режим по умолчанию (`xdp`) позволяет выбрать native XDP с переходом на generic XDP при отсутствии поддержки со стороны драйвера.

Если JDK установлен вне системного `PATH`, передайте путь при запуске:

```bash
sudo env JAVA_HOME="$JAVA_HOME" bash run.sh enp0s3
```

Скрипт автоматически загружает eBPF-объект через `bpftool`, закрепляет его карты в отдельном каталоге bpffs, получает их ID и передаёт их Java-приложению. Для завершения используйте `Ctrl+C`. Скрипт дождётся завершения Java, отсоединит загруженную им XDP-программу и удалит временные BPF pins.

Выбирайте тестовый интерфейс, поскольку перенаправляемые в AF_XDP кадры обрабатываются Java и не доставляются в сетевой стек. Java-приложение привязывается к RX-очереди 0. На прочих очередях кадры, для которых отсутствует XSK, передаются в сетевой стек.

## Обработка пакетов

Длина измеряется по кадру в XDP (`data_end - data`).

| Длина кадра | Действие | Счётчик |
| --- | --- | --- |
| До 512 байт включительно | `XDP_PASS` | `cnt_stack` |
| От 513 до 1518 байт включительно | Перенаправление в AF_XDP при наличии сокета | `cnt_xsk` |
| Свыше 1518 байт | `XDP_DROP`, событие `DROP_LARGE` | `cnt_drop` |
| Перенаправление невозможно | `XDP_PASS`, событие `XSK_MISS` | `cnt_xsk_miss` |

`cnt_total` увеличивается для каждого обработанного кадра. События аномалий записываются в BPF RingBuf объёмом 256 КиБ. Две 64-битные временные метки (`bpf_ktime_get_ns()`) передаются в Java в 16-байтной области XDP-метаданных перед кадром.

Верхний порог размера кадра можно изменить при сборке в диапазоне от 513 до 3840 байт:

```bash
MAX_FRAME_BYTES=2048 bash build.sh
```

Программа выводит счётчики трафика, сообщения об аномалиях, число полученных Java-пакетов и статистику задержек обработки.

Документация Linux: [AF_XDP](https://docs.kernel.org/networking/af_xdp.html), [XDP RX metadata](https://docs.kernel.org/networking/xdp-rx-metadata.html), [BPF Ring Buffer](https://docs.kernel.org/bpf/ringbuf.html).
