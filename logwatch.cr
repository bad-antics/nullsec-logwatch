# NullSec LogWatch - Security Log Analyzer
# Language: Crystal (Ruby-like with static types)
# Author: bad-antics
#
# Security Features:
# - Strong static typing
# - Null safety (Nil unions)
# - Bounds-checked arrays
# - Memory safety via GC
# - Immutable strings by default

require "option_parser"
require "file"
require "json"
require "colorize"

VERSION = "2.0.0"

BANNER = <<-BANNER
██╗      ██████╗  ██████╗ ██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗
██║     ██╔═══██╗██╔════╝ ██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║
██║     ██║   ██║██║  ███╗██║ █╗ ██║███████║   ██║   ██║     ███████║
██║     ██║   ██║██║   ██║██║███╗██║██╔══██║   ██║   ██║     ██╔══██║
███████╗╚██████╔╝╚██████╔╝╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║
╚══════╝ ╚═════╝  ╚═════╝  ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝
               bad-antics • Security Log Analyzer
═══════════════════════════════════════════════════════════════════════
BANNER

# ============================================================================
# Result Type (Explicit Error Handling)
# ============================================================================

abstract struct Result(T)
end

struct Ok(T) < Result(T)
  getter value : T
  
  def initialize(@value : T)
  end
end

struct Err(T) < Result(T)
  getter error : String
  
  def initialize(@error : String)
  end
end

# ============================================================================
# Validated Types
# ============================================================================

struct ValidatedPath
  getter path : String
  
  MAX_LENGTH = 4096
  
  def self.new(raw : String) : Result(ValidatedPath)
    return Err(ValidatedPath).new("Empty path") if raw.empty?
    return Err(ValidatedPath).new("Path too long") if raw.size > MAX_LENGTH
    return Err(ValidatedPath).new("Null byte in path") if raw.includes?('\0')
    return Err(ValidatedPath).new("File not found") unless File.exists?(raw)
    
    Ok(ValidatedPath).new(ValidatedPath.allocate.tap { |v| v.initialize_internal(raw) })
  end
  
  protected def initialize_internal(@path : String)
  end
end

# ============================================================================
# Log Entry Structure
# ============================================================================

enum Severity
  Critical
  High  
  Medium
  Low
  Info
  
  def color : Colorize::Color
    case self
    when Critical then Colorize::Color::Red
    when High     then Colorize::Color::LightRed
    when Medium   then Colorize::Color::Yellow
    when Low      then Colorize::Color::Cyan
    else               Colorize::Color::White
    end
  end
end

struct LogEntry
  property timestamp : String
  property source : String
  property message : String
  property severity : Severity
  property line_number : Int32
  
  def initialize(@timestamp, @source, @message, @severity, @line_number)
  end
end

# ============================================================================
# Security Patterns
# ============================================================================

SUSPICIOUS_PATTERNS = {
  # Authentication failures
  /failed password|authentication failure|invalid user/i => {Severity::High, "Auth Failure"},
  /failed login|login failed|unauthorized/i => {Severity::High, "Login Failure"},
  
  # Brute force indicators
  /repeated login failures|too many authentication failures/i => {Severity::Critical, "Brute Force"},
  /account locked|maximum retries exceeded/i => {Severity::Critical, "Account Lockout"},
  
  # Privilege escalation
  /sudo:|su:|privilege escalation|root access/i => {Severity::Medium, "Privilege Change"},
  /setuid|setgid|capability/i => {Severity::Medium, "Permission Change"},
  
  # Network anomalies
  /port scan|nmap|masscan/i => {Severity::High, "Port Scan"},
  /reverse shell|bind shell|nc -e|bash -i/i => {Severity::Critical, "Shell Activity"},
  /connection refused|connection reset/i => {Severity::Low, "Connection Issue"},
  
  # File system events
  /file deleted|rm -rf|shred/i => {Severity::Medium, "File Deletion"},
  /chmod 777|world writable/i => {Severity::High, "Insecure Permissions"},
  /crontab|cronjob|scheduled task/i => {Severity::Medium, "Scheduled Task"},
  
  # Malware indicators
  /cryptominer|xmrig|coinhive/i => {Severity::Critical, "Cryptominer"},
  /ransomware|encrypt|bitcoin|ransom/i => {Severity::Critical, "Ransomware"},
  /backdoor|rootkit|trojan/i => {Severity::Critical, "Malware"},
  
  # System events
  /kernel panic|segfault|core dumped/i => {Severity::High, "System Crash"},
  /out of memory|oom killer/i => {Severity::High, "Memory Issue"},
  /disk full|no space left/i => {Severity::Medium, "Disk Space"},
}

# ============================================================================
# Log Analyzer
# ============================================================================

class LogAnalyzer
  property entries : Array(LogEntry)
  property stats : Hash(Severity, Int32)
  
  def initialize
    @entries = [] of LogEntry
    @stats = Hash(Severity, Int32).new(0)
  end
  
  def analyze_file(path : ValidatedPath) : Nil
    line_num = 0
    
    File.each_line(path.path) do |line|
      line_num += 1
      next if line.blank?
      
      analyze_line(line, line_num)
    end
  end
  
  private def analyze_line(line : String, line_num : Int32) : Nil
    SUSPICIOUS_PATTERNS.each do |pattern, (severity, category)|
      if line.matches?(pattern)
        timestamp = extract_timestamp(line)
        
        entry = LogEntry.new(
          timestamp: timestamp,
          source: category,
          message: truncate(line, 100),
          severity: severity,
          line_number: line_num
        )
        
        @entries << entry
        @stats[severity] = @stats[severity] + 1
        break  # One match per line
      end
    end
  end
  
  private def extract_timestamp(line : String) : String
    # Common timestamp patterns
    patterns = [
      /(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})/,  # ISO format
      /(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/,      # Syslog format
      /(\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2}:\d{2})/, # US format
    ]
    
    patterns.each do |pattern|
      if match = line.match(pattern)
        return match[1]
      end
    end
    
    "Unknown"
  end
  
  private def truncate(str : String, max : Int32) : String
    str.size > max ? "#{str[0, max]}..." : str
  end
  
  def critical_count : Int32
    @stats[Severity::Critical]
  end
  
  def high_count : Int32
    @stats[Severity::High]
  end
  
  def total_findings : Int32
    @entries.size
  end
end

# ============================================================================
# Output Formatter
# ============================================================================

module Output
  extend self
  
  def banner
    puts BANNER.colorize(:red)
  end
  
  def header(text : String)
    puts "\n[*] #{text}".colorize(:cyan)
  end
  
  def success(text : String)
    puts "[✓] #{text}".colorize(:green)
  end
  
  def warning(text : String)
    puts "[!] #{text}".colorize(:yellow)
  end
  
  def error(text : String)
    puts "[✗] #{text}".colorize(:red)
  end
  
  def stats(analyzer : LogAnalyzer)
    header("Analysis Statistics")
    puts "  Total Findings:  #{analyzer.total_findings}"
    puts "  Critical:        #{analyzer.stats[Severity::Critical]}"
    puts "  High:            #{analyzer.stats[Severity::High]}"
    puts "  Medium:          #{analyzer.stats[Severity::Medium]}"
    puts "  Low:             #{analyzer.stats[Severity::Low]}"
  end
  
  def findings(analyzer : LogAnalyzer, limit : Int32 = 50)
    header("Security Findings")
    
    sorted = analyzer.entries.sort_by { |e| e.severity.value }
    
    sorted.first(limit).each do |entry|
      severity_str = "[#{entry.severity}]".colorize(entry.severity.color)
      puts "  #{severity_str} Line #{entry.line_number}: #{entry.source}"
      puts "    #{entry.timestamp} - #{entry.message}"
      puts
    end
    
    if sorted.size > limit
      puts "  ... and #{sorted.size - limit} more findings"
    end
  end
  
  def summary(analyzer : LogAnalyzer)
    if analyzer.critical_count > 0
      error("Critical security events detected!")
    elsif analyzer.high_count > 0
      warning("High severity events detected")
    elsif analyzer.total_findings > 0
      warning("#{analyzer.total_findings} security events found")
    else
      success("No security events detected")
    end
  end
end

# ============================================================================
# Main Entry
# ============================================================================

def main
  file_path : String? = nil
  show_all = false
  json_output = false
  
  parser = OptionParser.new do |opts|
    opts.banner = "Usage: nullsec-logwatch [options] <logfile>"
    
    opts.on("-a", "--all", "Show all findings (not just top 50)") { show_all = true }
    opts.on("-j", "--json", "Output as JSON") { json_output = true }
    opts.on("-v", "--version", "Show version") { puts "NullSec LogWatch v#{VERSION}"; exit 0 }
    opts.on("-h", "--help", "Show help") { puts opts; exit 0 }
    
    opts.unknown_args do |args|
      file_path = args.first? 
    end
  end
  
  parser.parse
  
  Output.banner unless json_output
  
  unless file_path
    Output.error("Usage: nullsec-logwatch <logfile>")
    exit 1
  end
  
  # Validate path
  case validated = ValidatedPath.new(file_path.not_nil!)
  when Ok(ValidatedPath)
    path = validated.value
  when Err(ValidatedPath)
    Output.error(validated.error)
    exit 1
  else
    Output.error("Unknown error")
    exit 1
  end
  
  Output.header("Analyzing: #{file_path}") unless json_output
  
  analyzer = LogAnalyzer.new
  analyzer.analyze_file(path)
  
  if json_output
    output = {
      "total" => analyzer.total_findings,
      "critical" => analyzer.critical_count,
      "high" => analyzer.high_count,
      "findings" => analyzer.entries.map { |e|
        {
          "severity" => e.severity.to_s,
          "source" => e.source,
          "message" => e.message,
          "line" => e.line_number,
          "timestamp" => e.timestamp
        }
      }
    }
    puts output.to_json
  else
    Output.stats(analyzer)
    Output.findings(analyzer, show_all ? Int32::MAX : 50)
    Output.summary(analyzer)
  end
end

main
