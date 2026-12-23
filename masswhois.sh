#!/usr/bin/env bash

# MassWhois - CSV Edition
# Single and Bulk WHOIS Lookup Tool
# Output Format: CSV

# Banner
banner() {
    echo "========================================"
    echo "          MASSWHOIS CSV EDITION         "
    echo "========================================"
    echo "    Bulk WHOIS Lookup and CSV Export    "
    echo "========================================"
}

banner

# Help
display_help() {
    echo ""
    echo "MassWhois - CSV Edition"
    echo ""
    echo "Usage:"
    echo "  $0 [domain_list.txt] [output.csv]"
    echo "  $0 [domain] [output.csv]"
    echo ""
    echo "Options:"
    echo "  --help    Display this help message"
    echo ""
    echo "Examples:"
    echo "  $0 domains.txt results.csv"
    echo "  $0 example.com results.csv"
    echo "  $0 8.8.8.8 results.csv"
    echo ""
    exit 0
}

# Check help
if [[ "${1:-}" == "--help" ]]; then
    display_help
fi

# Validate arguments
if [[ "$#" -ne 2 ]]; then
    echo "Usage: $0 [domain_list.txt|domain] [output.csv]"
    echo "Try '$0 --help' for more information."
    exit 1
fi

input="$1"
output_file="$2"

# Check WHOIS installation
if ! command -v whois >/dev/null 2>&1; then
    echo "[ERROR] WHOIS is not installed."
    echo "Install it using:"
    echo "  sudo apt install whois"
    exit 1
fi

# Ensure CSV extension
if [[ "$output_file" != *.csv ]]; then
    output_file="${output_file}.csv"
fi

# Prevent overwriting the input file
if [[ -f "$input" && "$input" -ef "$output_file" ]]; then
    echo "[ERROR] Input and output files cannot be the same."
    exit 1
fi

# Clean domain names
clean_domain() {
    local domain="$1"

    # Remove Windows carriage returns
    domain="${domain//$'\r'/}"

    # Remove leading and trailing whitespace
    domain=$(printf '%s' "$domain" | xargs)

    # Remove protocols
    domain="${domain#https://}"
    domain="${domain#http://}"

    # Remove www prefix
    domain="${domain#www.}"

    # Remove URL paths
    domain="${domain%%/*}"

    # Remove trailing dot
    domain="${domain%.}"

    printf '%s' "$domain"
}

# Filter unwanted WHOIS lines
filter_whois_output() {
    local whois_output="$1"

    printf '%s\n' "$whois_output" | grep -v -i -E \
        "NOTICE:|TERMS OF USE:|VeriSign|For more information on Whois status codes|registrar's sponsorship of the domain name registration in the registry is|database through the use of electronic processes that are high-volume and automated|submit a Whois query|VeriSign reserves the right|mass unsolicited|high.volume automated|repackaging, dissemination or other use of this Data|restrict your access to the Whois database"
    
    return 0
}

# Escape values for CSV
csv_escape() {
    local value="$1"

    # Escape double quotes
    value="${value//\"/\"\"}"

    # Enclose field in double quotes
    printf '"%s"' "$value"
}

# Write CSV header
printf 'Domain,WHOIS_Result,Status\n' > "$output_file" || {
    echo "[ERROR] Cannot write to $output_file"
    exit 1
}

# Counters
total=0
successful=0
failed=0

# Process WHOIS lookup
process_domain() {
    local domain="$1"
    local cleaned_domain
    local raw_output
    local filtered_output
    local status
    local exit_code

    cleaned_domain=$(clean_domain "$domain")

    # Skip empty lines and comments
    [[ -z "$cleaned_domain" ]] && return
    [[ "$cleaned_domain" == \#* ]] && return

    ((total+=1))

    echo "[INFO] Processing: $cleaned_domain"

    # Execute WHOIS
    raw_output=$(whois "$cleaned_domain" 2>&1)
    exit_code=$?

    # Filter WHOIS response
    filtered_output=$(filter_whois_output "$raw_output")

    # Determine status
    if [[ "$exit_code" -ne 0 ]]; then
        status="FAILED"
        ((failed+=1))

    elif [[ -z "${filtered_output//[[:space:]]/}" ]]; then
        status="NO_DATA"
        ((failed+=1))

    else
        status="SUCCESS"
        ((successful+=1))
    fi

    # Write CSV row
    {
        csv_escape "$cleaned_domain"
        printf ','

        csv_escape "$filtered_output"
        printf ','

        csv_escape "$status"
        printf '\n'
    } >> "$output_file"

    echo "[${status}] $cleaned_domain"
}

# Determine input type
if [[ -f "$input" ]]; then

    echo ""
    echo "[INFO] Bulk WHOIS lookup started."
    echo "[INFO] Input file: $input"
    echo "[INFO] Output file: $output_file"
    echo ""

    while IFS= read -r domain || [[ -n "$domain" ]]; do
        process_domain "$domain"
    done < "$input"

else

    echo ""
    echo "[INFO] Single WHOIS lookup started."
    echo ""

    process_domain "$input"

fi

# Summary
echo ""
echo "========================================"
echo "             SCAN SUMMARY               "
echo "========================================"
echo "Total Processed : $total"
echo "Successful      : $successful"
echo "Failed/No Data  : $failed"
echo "Output File     : $output_file"
echo "========================================"
echo ""
echo "[DONE] WHOIS results exported to CSV."
