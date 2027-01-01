OCAMLOPT ?= ocamlopt
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
DESTDIR ?=

EXE_ =
EXE_Windows_NT = .exe
EXE ?= $(EXE_$(OS))

BUILD_DIR = build
BIN_DIR = bin
TARGET = $(BUILD_DIR)/airlock$(EXE)
BIN = $(BIN_DIR)/airlock$(EXE)

OCAMLFLAGS = -O2 -I +unix -I +str -I $(BUILD_DIR) -w +a-4-40-42-70 -warn-error +a

CMX_FILES = \
	$(BUILD_DIR)/types.cmx \
	$(BUILD_DIR)/platform.cmx \
	$(BUILD_DIR)/config.cmx \
	$(BUILD_DIR)/policy.cmx \
	$(BUILD_DIR)/rules.cmx \
	$(BUILD_DIR)/license.cmx \
	$(BUILD_DIR)/artifact.cmx \
	$(BUILD_DIR)/git.cmx \
	$(BUILD_DIR)/pr.cmx \
	$(BUILD_DIR)/scanner.cmx \
	$(BUILD_DIR)/render.cmx \
	$(BUILD_DIR)/tests.cmx \
	$(BUILD_DIR)/main.cmx

.PHONY: all build test install uninstall clean

all: build

build: $(BIN)

$(BUILD_DIR)/types.cmx: src/types.ml
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/types.ml

$(BUILD_DIR)/platform.cmx: src/platform.ml $(BUILD_DIR)/types.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/platform.ml

$(BUILD_DIR)/config.cmx: src/config.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/config.ml

$(BUILD_DIR)/policy.cmx: src/policy.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/policy.ml

$(BUILD_DIR)/rules.cmx: src/rules.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx $(BUILD_DIR)/policy.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/rules.ml

$(BUILD_DIR)/license.cmx: src/license.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx $(BUILD_DIR)/policy.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/license.ml

$(BUILD_DIR)/artifact.cmx: src/artifact.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx $(BUILD_DIR)/policy.cmx $(BUILD_DIR)/rules.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/artifact.ml

$(BUILD_DIR)/git.cmx: src/git.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx $(BUILD_DIR)/policy.cmx $(BUILD_DIR)/rules.cmx $(BUILD_DIR)/license.cmx $(BUILD_DIR)/artifact.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/git.ml

$(BUILD_DIR)/pr.cmx: src/pr.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx $(BUILD_DIR)/policy.cmx $(BUILD_DIR)/rules.cmx $(BUILD_DIR)/license.cmx $(BUILD_DIR)/artifact.cmx $(BUILD_DIR)/git.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/pr.ml

$(BUILD_DIR)/scanner.cmx: src/scanner.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx $(BUILD_DIR)/policy.cmx $(BUILD_DIR)/rules.cmx $(BUILD_DIR)/artifact.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/scanner.ml

$(BUILD_DIR)/render.cmx: src/render.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/rules.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/render.ml

$(BUILD_DIR)/tests.cmx: src/tests.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx $(BUILD_DIR)/policy.cmx $(BUILD_DIR)/rules.cmx $(BUILD_DIR)/license.cmx $(BUILD_DIR)/artifact.cmx $(BUILD_DIR)/git.cmx $(BUILD_DIR)/pr.cmx $(BUILD_DIR)/scanner.cmx $(BUILD_DIR)/render.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/tests.ml

$(BUILD_DIR)/main.cmx: src/main.ml $(BUILD_DIR)/types.cmx $(BUILD_DIR)/platform.cmx $(BUILD_DIR)/config.cmx $(BUILD_DIR)/policy.cmx $(BUILD_DIR)/rules.cmx $(BUILD_DIR)/license.cmx $(BUILD_DIR)/artifact.cmx $(BUILD_DIR)/git.cmx $(BUILD_DIR)/pr.cmx $(BUILD_DIR)/scanner.cmx $(BUILD_DIR)/render.cmx $(BUILD_DIR)/tests.cmx
	@mkdir -p $(BUILD_DIR)
	$(OCAMLOPT) $(OCAMLFLAGS) -c -o $@ src/main.ml

$(TARGET): $(CMX_FILES)
	$(OCAMLOPT) $(OCAMLFLAGS) unix.cmxa str.cmxa $(CMX_FILES) -o $(TARGET)

$(BIN): $(TARGET)
	@mkdir -p $(BIN_DIR)
	cp -f $(TARGET) $(BIN)
	chmod 0755 $(BIN)

test: build
	./$(BIN) self-test

install: build
	mkdir -p "$(DESTDIR)$(BINDIR)"
	rm -f "$(DESTDIR)$(BINDIR)/airlock$(EXE)"
	if [ -n "$(DESTDIR)" ]; then \
		cp -f "$(BIN)" "$(DESTDIR)$(BINDIR)/airlock$(EXE)"; \
		chmod 0755 "$(DESTDIR)$(BINDIR)/airlock$(EXE)"; \
	else \
		ln -s "$$(pwd)/$(BIN)" "$(DESTDIR)$(BINDIR)/airlock$(EXE)"; \
	fi

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/airlock$(EXE)"

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)/airlock $(BIN_DIR)/airlock.exe
