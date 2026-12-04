class VirusTotalController < ApplicationController
  def query
    domain = params[:domain]
    unless domain.present?
      @response = {}
      return
    end

    @response = VirusTotalService.new.domain_report(domain)

    if @response.present?
      save_or_update_vt_data(domain, @response)
    else
      Rails.logger.error "Empty response from VirusTotal for domain: #{domain}"
    end

    respond_to do |format|
      format.html
      format.json { render json: @response }
    end
  end

  private

  def save_or_update_vt_data(domain, response)
    vt = VirusTotal.where("data.domain" => domain).first_or_initialize

    # Prepare and merge subdomains as before
    existing_subdomains = SubdomainData.where(scan_id: vt.id).pluck(:subdomains).flatten || []
    vt_subdomains = (response['subdomains'] || []).select { |s| s.is_a?(String) && s.include?(domain) }
    httpx_results = HttpxProcessor.scan(vt_subdomains, domain)

    enriched_subdomains = vt_subdomains.map do |subdomain|
      scan_result = httpx_results.find do |r|
        uri = URI.parse(r['url'].to_s.downcase) rescue nil
        next unless uri
        uri.host == subdomain.downcase || uri.host == "www.#{subdomain.downcase}"
      end || httpx_results.find { |r| r['url'].to_s.downcase.include?(subdomain.downcase) } || {}

      {
        'name' => subdomain,
        'active' => scan_result.present?,
        'status_code' => scan_result['status_code'],
        'title' => scan_result['title'],
        'technologies' => scan_result['tech'] || [],
        'timestamp' => Time.now.utc,
        'url' => scan_result['url']
      }
    end

    merged_subdomains = (existing_subdomains + enriched_subdomains).uniq { |sd| sd['name'] }

    # Build vt data hash with domain and other top-level info
    vt.data = {
      'domain' => domain,
      'webutation_info' => extract_webutation_info(response),
      'whois' => response['whois'],
      'last_updated' => Time.now.utc
    }

    if vt.save
      Rails.logger.info "VirusTotal record saved/updated for #{domain}"

      # Now save or update associated data documents for this scan_id

      # IpData
      ip_data = IpData.find_or_initialize_by(scan_id: vt.id)
      ip_data.dns_resolutions = extract_dns_resolutions(response)
      # Keep existing reverse_ip_lookups if any or empty array
      ip_data.reverse_ip_lookups ||= []
      ip_data.save!

      # SubdomainData
      subdomain_data = SubdomainData.find_or_initialize_by(scan_id: vt.id)
      subdomain_data.subdomains = merged_subdomains
      subdomain_data.save!

      # UrlData
      url_data = UrlData.find_or_initialize_by(scan_id: vt.id)
      url_data.detected_urls = extract_urls(response['detected_urls'])
      url_data.undetected_urls = extract_urls(response['undetected_urls'])
      url_data.save!

      # FileData
      file_data = FileData.find_or_initialize_by(scan_id: vt.id)
      file_data.detected_samples = extract_detected_samples(response)
      file_data.undetected_samples = extract_undetected_samples(response)
      file_data.save!

      # Trigger reverse IP lookups asynchronously or immediately
      ReverseIpLookupService.perform(vt)

      # Process wayback data (which now will update SubdomainData as needed)
      WaybackProcessor.process(domain)
    else
      Rails.logger.error "Failed to save VirusTotal record: #{vt.errors.full_messages.join(', ')}"
    end
  end

  # Helper extraction methods unchanged
  def extract_webutation_info(response)
    return nil unless response['Webutation domain info']

    {
      adult_content: response['Webutation domain info']['Adult content'],
      safety_score: response['Webutation domain info']['Safety score'],
      verdict: response['Webutation domain info']['Verdict'],
      category: response['Webutation domain info']['alphaMountain.ai category']
    }
  end

  def extract_dns_resolutions(response)
    (response['resolutions'] || []).map do |resolution|
      {
        ip_address: resolution['ip_address'],
        last_resolved: resolution['last_resolved']
      }
    end
  end

  def extract_detected_samples(response)
    extract_samples(response, 'detected')
  end

  def extract_undetected_samples(response)
    extract_samples(response, 'undetected')
  end

  def extract_urls(urls_data)
    return [] unless urls_data.is_a?(Array)

    urls_data.map do |url_data|
      if url_data.is_a?(Hash)
        {
          url: url_data['url'],
          scan_id: url_data['scan_id'],
          positives: url_data['positives'],
          total: url_data['total'],
          scan_date: url_data['scan_date']
        }
      else
        {
          url: url_data[0],
          scan_id: url_data[1],
          positives: url_data[2],
          total: url_data[3],
          scan_date: url_data[4]
        }
      end
    end
  end

  def extract_samples(response, type)
    samples = []

    %w[communicating downloaded referrer].each do |sample_type|
      key = "#{type}_#{sample_type}_samples"
      next unless response[key]

      samples += response[key].map do |sample|
        {
          type: sample_type.gsub('_', ' '),
          date: sample['date'],
          sha256: sample['sha256'],
          positives: sample['positives'],
          total: sample['total']
        }
      end
    end

    samples
  end
end
