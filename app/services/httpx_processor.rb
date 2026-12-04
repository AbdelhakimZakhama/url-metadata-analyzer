class HttpxProcessor
  def self.scan_from_db(domain, scan_id)
    return [] unless scan_id

    # Get all subdomains from the database for this scan
    subdomain_data = SubdomainData.find_by(scan_id: scan_id)
    return [] unless subdomain_data

    subdomains = subdomain_data.subdomains.pluck(:name).uniq
    scan(subdomains, domain)
  end

  def self.scan(subdomains, domain)
    return [] if subdomains.empty?

    input_file = Rails.root.join('tmp', "subdomains_#{domain.parameterize}.txt").to_s
    output_file = Rails.root.join('tmp', "httpx_results_#{domain.parameterize}.json").to_s

    begin
      # Write both http and https versions for better coverage
      protocols = ['http://', 'https://']
      urls = subdomains.flat_map { |s| protocols.map { |p| "#{p}#{s}" } }
      File.write(input_file, urls.join("\n"))
    
      command = "cat #{Shellwords.escape(input_file)} | httpx -sc -title -tech-detect -json -o #{Shellwords.escape(output_file)}"
      Rails.logger.info "Executing Httpx command: #{command}"
      system(command)

      unless $?.success?
        error = File.exist?(output_file) ? File.read(output_file) : "Command failed"
        Rails.logger.error "Httpx scan failed: #{error}"
        return []
      end

      if File.exist?(output_file)
        results = File.readlines(output_file).map { |line| JSON.parse(line) rescue nil }.compact
        Rails.logger.info "Httpx scan completed. Results: #{results.size}"
        results
      else
        Rails.logger.error "No httpx output file created"
        []
      end
    rescue => e
      Rails.logger.error "HttpxProcessor error: #{e.message}"
      []
    ensure
      File.delete(input_file) if File.exist?(input_file)
      File.delete(output_file) if File.exist?(output_file)
    end
  end
end