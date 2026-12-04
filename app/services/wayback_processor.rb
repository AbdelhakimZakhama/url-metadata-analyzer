class WaybackProcessor
  def self.process(domain)
    virus_total = VirusTotal.where("data.domain" => domain).first
    return unless virus_total

    status_file = Rails.root.join('tmp', "wayback_status_#{domain.parameterize}.json").to_s
    output_file = Rails.root.join('tmp', "domain_#{domain.parameterize}.txt").to_s

    File.write(status_file, {
      domain: domain,
      status: 'initializing',
      start_time: Time.now.iso8601
    }.to_json)

    begin
      update_status(status_file, 'running', 0)
      FileUtils.mkdir_p(Rails.root.join('tmp'))

      # Changed from waybackurls to waymore command
      command = "waymore -i #{Shellwords.escape(domain)} -mode U -oU #{Shellwords.escape(output_file)}"
      Rails.logger.info "Executing waymore command: #{command}"
      system(command)

      unless $?.success?
        raise "Command failed with status #{$?.exitstatus}"
      end

      unless File.exist?(output_file)
        raise "Waymore output file not found at #{output_file}"
      end

      waymore_results = File.readlines(output_file).map(&:chomp)
      clean_domains = process_results(waymore_results)

      # Initialize subdomains_data with existing subdomains from the database
      subdomain_data = SubdomainData.find_or_initialize_by(scan_id: virus_total.id)
      subdomains_data = subdomain_data.subdomains || []

      # Get existing subdomain names
      existing_subdomain_names = subdomains_data.map { |sd| sd[:name] }

      # Get new subdomains that aren't already in the database
      new_subdomains = clean_domains - existing_subdomain_names

      if new_subdomains.any? || subdomains_data.empty?
        # Scan all subdomains (existing + new) with httpx
        all_subdomains_to_scan = (existing_subdomain_names + new_subdomains).uniq
        httpx_results = HttpxProcessor.scan(all_subdomains_to_scan, domain)

        # Update existing subdomains data
        subdomains_data = subdomains_data.map do |subdomain|
          result = httpx_results.find { |r| r['url']&.include?(subdomain[:name]) } || {}
          {
            name: subdomain[:name],
            active: !result.empty?,
            status_code: result['status_code'],
            title: result['title'],
            technologies: result['tech'] || [],
            timestamp: Time.now.utc
          }
        end

        # Add new subdomains
        new_subdomains.each do |subdomain|
          result = httpx_results.find { |r| r['url']&.include?(subdomain) } || {}
          subdomains_data << {
            name: subdomain,
            active: !result.empty?,
            status_code: result['status_code'],
            title: result['title'],
            technologies: result['tech'] || [],
            timestamp: Time.now.utc
          }
        end

        # Save the updated data
        subdomain_data.subdomains = subdomains_data
        subdomain_data.save!
      end

      update_status(status_file, 'completed', waymore_results.size, 
                   new_domains: new_subdomains.size,
                   total_domains: subdomains_data.size)

      { success: true, processed: waymore_results.size, new_subdomains: new_subdomains.size }
    rescue => e
      update_status(status_file, 'failed', 0, error: e.message)
      raise
    ensure
      File.delete(output_file) if File.exist?(output_file)
    end
  end

  private

  def self.process_results(results)
    results.reject { |url| url.strip.empty? || url.include?('cat:') }
           .map do |url|
             url.gsub(/(https?:\/\/)?(www\.)?/i, '')
                .split('/').first
                .split('?').first
                .gsub(/:\d+$/, '')
                .strip
           end.compact.uniq.sort
  end

  def self.update_status(file, status, count = 0, extras = {})
    extras = { new_domains: extras } if extras.is_a?(Integer)
    extras = { error: extras } if extras.is_a?(String)
    extras ||= {}

    status_data = {
      status: status,
      processed: count,
      updated_at: Time.now.iso8601
    }.merge(extras)

    File.write(file, status_data.to_json)
  end
end