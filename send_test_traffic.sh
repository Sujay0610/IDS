#!/bin/bash
################################################################################
# Send Test Traffic to IDS
################################################################################
# Sends PCAP traffic to Intel NIC for IDS testing
################################################################################

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REALTEK_NIC="enp5s0"
PCAP_DIR="${SCRIPT_DIR}/dpdk_suricata_ml_pipeline/pcap_samples"
CICIDS_PCAP_DIR="${SCRIPT_DIR}/dpdk_suricata_ml_pipeline/CICIDS2017_real_pcaps"
WEDNESDAY_FIXED_PCAP="${CICIDS_PCAP_DIR}/Wednesday-fixed.pcap"
REPLAY_SPEED=10

CUSTOM_PCAP=""

usage() {
    cat <<EOF
Usage: $0 [options]

Options:
  --pcap <file>           Replay this PCAP (skip menu)
  --speed <mbps>          tcpreplay speed in Mbps (default: ${REPLAY_SPEED})
  (simulation options removed)
  -h, --help              Show this help

Examples:
        $0
    $0 --pcap dpdk_suricata_ml_pipeline/CICIDS2017_real_pcaps/Friday-WorkingHours.pcap
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --pcap)
            shift
            CUSTOM_PCAP="$1"
            ;;
        --speed)
            shift
            REPLAY_SPEED="$1"
            ;;
        # simulation flags removed
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            usage
            exit 1
            ;;
    esac
    shift || true
done

ensure_pipeline_ready() {
    local missing=()
    if ! pgrep -f "suricata.*--dpdk" >/dev/null 2>&1; then
        missing+=("Suricata DPDK")
    fi
    if ! pgrep -f "dpdk_feature_engine.py" >/dev/null 2>&1; then
        missing+=("DPDK feature engine")
    fi

    if [ ${#missing[@]} -gt 0 ]; then
        echo -e "${YELLOW}⚠️  Pipeline components not running: ${missing[*]}.${NC}"
        echo "Start the real-time pipeline (run_realtime_engine_dpdk.sh start) before replaying traffic."
        exit 1
    fi
}

## simulation helpers removed; tcpreplay-only flow

run_tcpreplay() {
    local pcap_path="$1"
    echo -e "\n${CYAN}Sending: $(basename "$pcap_path")${NC}"
    echo -e "Interface: ${REALTEK_NIC}"
    echo -e "Speed: ${REPLAY_SPEED} Mbps\n"

    if ! sudo tcpreplay --intf1="$REALTEK_NIC" --mbps="$REPLAY_SPEED" "$pcap_path"; then
        echo -e "${RED}❌ tcpreplay failed for $(basename "$pcap_path")${NC}"
        return 1
    fi
    return 0
}

# Colors
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${BOLD}${CYAN}Sending Test Traffic to IDS${NC}\n"
ensure_pipeline_ready

if [ ! -d "$PCAP_DIR" ]; then
    echo -e "${YELLOW}⚠️  PCAP directory not found${NC}"
    exit 1
fi

if ! command -v tcpreplay &> /dev/null; then
    echo -e "${YELLOW}⚠️  tcpreplay not installed${NC}"
    echo "Install: sudo apt install tcpreplay"
    exit 1
fi

if [ -n "$CUSTOM_PCAP" ]; then
    if [ ! -f "$CUSTOM_PCAP" ]; then
        echo -e "${YELLOW}⚠️  Provided PCAP not found: $CUSTOM_PCAP${NC}"
        exit 1
    fi
    if ! run_tcpreplay "$CUSTOM_PCAP"; then
        echo -e "${RED}❌ Unable to send traffic${NC}"
        exit 1
    fi
    echo -e "\n${GREEN}✓ Traffic sent successfully${NC}"
    echo -e "${CYAN}Check IDS logs:${NC} tail -f logs/feature_engine.log"
    exit 0
fi

echo -e "${BOLD}Available PCAP files:${NC}"
ls -lh "$PCAP_DIR"/*.pcap | awk '{print "  " $9 " (" $5 ")"}'
if [ -f "$WEDNESDAY_FIXED_PCAP" ]; then
    ls -lh "$WEDNESDAY_FIXED_PCAP" | awk '{print "  " $9 " (" $5 ")"}'
fi
echo ""

echo -e "${BOLD}Select traffic type:${NC}"
echo "  1) Normal traffic (26KB)"
echo "  2) DoS attack (2.8MB)"
echo "  3) Mixed traffic (8.2MB)"
if [ -f "$WEDNESDAY_FIXED_PCAP" ]; then
    echo "  4) CICIDS Wednesday-fixed.pcap (~1.3GB)"
    echo "  5) All files in sequence"
else
    echo "  4) All files in sequence"
fi
echo ""
if [ -f "$WEDNESDAY_FIXED_PCAP" ]; then
    read -p "Choice [1-5]: " choice
else
    read -p "Choice [1-4]: " choice
fi

case $choice in
    1)
        PCAP="$PCAP_DIR/normal_traffic.pcap"
        run_tcpreplay "$PCAP" || exit 1
        ;;
    2)
        PCAP="$PCAP_DIR/dos_traffic_sample.pcap"
        run_tcpreplay "$PCAP" || exit 1
        ;;
    3)
        PCAP="$PCAP_DIR/mixed_traffic_sample.pcap"
        run_tcpreplay "$PCAP" || exit 1
        ;;
    4)
        if [ -f "$WEDNESDAY_FIXED_PCAP" ]; then
            run_tcpreplay "$WEDNESDAY_FIXED_PCAP" || exit 1
        else
            echo -e "\n${CYAN}Sending all PCAP files...${NC}\n"
            for pcap in "$PCAP_DIR"/*.pcap; do
                echo -e "${GREEN}→ Sending $(basename "$pcap")${NC}"
                run_tcpreplay "$pcap" || exit 1
                echo ""
                sleep 2
            done
            echo -e "${GREEN}✓ All files sent${NC}"
        fi
        ;;
    5)
        if [ -f "$WEDNESDAY_FIXED_PCAP" ]; then
            echo -e "\n${CYAN}Sending all PCAP files...${NC}\n"
            for pcap in "$PCAP_DIR"/*.pcap "$WEDNESDAY_FIXED_PCAP"; do
                echo -e "${GREEN}→ Sending $(basename "$pcap")${NC}"
                run_tcpreplay "$pcap" || exit 1
                echo ""
                sleep 2
            done
            echo -e "${GREEN}✓ All files sent${NC}"
        else
            echo "Invalid choice"
            exit 1
        fi
        ;;
    *)
        echo "Invalid choice"
        exit 1
        ;;
esac

echo -e "${GREEN}✓ Traffic sent successfully${NC}"
echo -e "${CYAN}Check IDS logs:${NC} tail -f logs/feature_engine.log"
